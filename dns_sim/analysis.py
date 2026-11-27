"""Change planning, prediction/verification, diagnosis and remediation.

Prediction is *analytic*, derived only from the zone's SOA values and each
cache layer's policy.  It is then compared path by path against the wire-level
simulation.  Where the analytic model and the simulator disagree, the
difference is reported with the mechanism that caused it (stale serving, an
aggressive-negative ancestor entry, a forwarder chain) instead of being hidden.

For a path, the failure window is:

    start = (first user query after the name disappeared while the path's
             positive copy has already expired)
    end   = start + T_neg(innermost layer that answered the first failure)

because after the first negative answer every layer above it in the path copies
that negative answer and keeps it for *its own* negative TTL, so the longest
negative TTL on the path is what determines recovery.

The exact user-query phases and the exact TTLs of entries created during
warm-up are details of the wire simulation, so the analytic prediction is
"within one query cadence" and is judged with a tolerance of 1.5 cadence.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from . import wire
from .engine import (CADENCE, STATE_FAIL, STATE_OK, STATE_STALE, Simulation,
                     base_world, qtype_of)
from .world import Scenario
from .zone import ChangeOp


# ---------------------------------------------------------------------------
# zone / change facts
# ---------------------------------------------------------------------------


def zone_neg_params(scenario: Scenario, world) -> Tuple[int, int]:
    z = world.zone(scenario.zone)
    soa_ttl, neg = z.soa.ttl, z.soa.negative_ttl
    for op in scenario.ops:
        if op.kind == "set_negative_ttl" and op.value is not None:
            neg = int(op.value)
        if op.kind == "set_soa_ttl" and op.value is not None:
            soa_ttl = int(op.value)
    return soa_ttl, neg


def _covers(op: ChangeOp, probe: str) -> bool:
    touched = wire.normalize_name(op.name)
    if touched == probe:
        return True
    return op.kind == "del" and wire.is_subdomain(probe, touched)


def name_gone_window(scenario: Scenario) -> Optional[Tuple[float, float]]:
    """[delete time, re-add time] for the probe name, if the name ever vanishes.

    A delete of an ancestor counts: every descendant becomes NXDOMAIN too.
    """
    probe = wire.normalize_name(scenario.qname)
    gone_at = None
    back_at = None
    for op in sorted(scenario.ops, key=lambda o: o.at):
        if op.kind == "del" and _covers(op, probe) and gone_at is None:
            gone_at = float(op.at)
        elif op.kind == "add" and _covers(op, probe) and gone_at is not None:
            back_at = float(op.at)
            break
    if gone_at is None:
        return None
    return gone_at, (back_at if back_at is not None else max(o.at for o in scenario.ops))


def positive_ttl(scenario: Scenario, world) -> int:
    z = world.zone(scenario.zone)
    qt = qtype_of(scenario.qtype)
    ttl = z.ttl_for(scenario.qname, qt)
    for op in scenario.ops:
        if op.kind == "set_ttl" and _covers(op, wire.normalize_name(scenario.qname)):
            ttl = int(op.value or 0)
    return int(ttl)


def max_negative_ttl(scenario: Scenario, world) -> int:
    soa_ttl, neg = zone_neg_params(scenario, world)
    pools = list(world.policies.values())
    for ep in world.endpoints.values():
        pools += [ep.app_policy, ep.os_policy]
    worst = 0
    for p in pools:
        eff = p.effective_negative_ttl(soa_ttl, neg)
        if eff:
            worst = max(worst, eff)
    return worst


# ---------------------------------------------------------------------------
# layers of a path
# ---------------------------------------------------------------------------


def layer_chain(world, path_key: str) -> List[dict]:
    """Caching layers of a path: app, OS, resolver stages, upstream stages."""
    path = world.paths[path_key]
    ep = world.endpoints[path.endpoint_key]
    chain = [
        {"label": f"{path.label} / 应用缓存", "policy": ep.app_policy, "kind": "app"},
        {"label": f"{path.label} / 系统缓存", "policy": ep.os_policy, "kind": "os"},
    ]
    rr = world.resolvers[path.resolver_key]
    for stage_name, policy_key in rr.stages:
        chain.append({"label": f"{rr.name} / {stage_name}",
                      "policy": world.policies[policy_key], "kind": "resolver"})
    if rr.upstream:
        up = world.resolvers[rr.upstream]
        for stage_name, policy_key in up.stages:
            chain.append({"label": f"{up.name} / {stage_name}",
                          "policy": world.policies[policy_key], "kind": "resolver"})
    return chain


def layer_negative_ttls(scenario: Scenario, world, path_key: str) -> List[Tuple[str, str, int]]:
    soa_ttl, neg = zone_neg_params(scenario, world)
    out = []
    for layer in layer_chain(world, path_key):
        eff = layer["policy"].effective_negative_ttl(soa_ttl, neg)
        out.append((layer["kind"], layer["label"], int(eff) if eff else 0))
    return out


# ---------------------------------------------------------------------------
# prediction
# ---------------------------------------------------------------------------


def _phase(path_key: str) -> Tuple[float, float]:
    w = base_world()
    order = list(w.paths)
    i = order.index(path_key) if path_key in order else 0
    cad = CADENCE.get(w.paths[path_key].endpoint_key, 60.0)
    return (-900.0 + (i * 2.37) % cad, cad)


def predict_path(scenario: Scenario, world, path_key: str) -> dict:
    """Analytic prediction for one path.

    Returns predicted first failure and recovery (absolute sim time).
    """
    win = name_gone_window(scenario)
    if win is None:
        return {"path": path_key, "fail": None, "recovery": None,
                "reason": "名字在变更序列中从未消失，不应出现解析失败",
                "layers": layer_negative_ttls(scenario, world, path_key)}
    gone, back = win
    pos_ttl = positive_ttl(scenario, world)
    layers = layer_negative_ttls(scenario, world, path_key)
    # Negative TTL that governs recovery: the longest surviving copy, because
    # each layer keeps its own copy for its own TTL.
    longest = max([t for _, _, t in layers] or [0])
    # A query immediately after `gone` still gets the cached positive answer
    # for the rest of pos_ttl.  It starts failing at the next query grid point
    # after max(gone, gone + pos_ttl_shorter_than_delete...).  The positive
    # entry relevant here was created during warm-up; its expiry is within one
    # cadence of `gone + pos_ttl`.
    phase, cad = _phase(path_key)
    first_query = phase + cad * _ceil((max(gone + pos_ttl, gone) - phase) / cad)
    if first_query > back:
        # The name came back before any cache expired -> no failure
        return {"path": path_key, "fail": None, "recovery": None,
                "reason": "名字在缓存过期前已恢复",
                "layers": layers, "longest_negative_ttl": longest}
    fail = first_query
    # Recovery: the first query at least `longest` seconds after the first
    # failure AND after the name came back.
    need = max(back, fail + longest)
    recovery = phase + cad * _ceil((need - phase) / cad)
    return {
        "path": path_key,
        "fail": fail,
        "recovery": recovery,
        "reason": f"名字在 {gone:.0f}s 消失、{back:.0f}s 恢复；最长否定 TTL {longest}s",
        "layers": layers,
        "longest_negative_ttl": longest,
        "positive_ttl": pos_ttl,
        "held_by": max(layers, key=lambda x: x[2])[1] if layers else None,
    }


def _ceil(x: float) -> int:
    import math
    return int(math.ceil(x - 1e-9))


def verify_path(actual: dict, predicted: dict, cadence: float) -> dict:
    af, ar = actual.get("fail_start"), actual.get("recovery")
    pf, pr = predicted.get("fail"), predicted.get("recovery")
    tol = cadence * 1.5 + 5
    fail_match = (af is None and pf is None) or (
        af is not None and pf is not None and abs(af - pf) <= tol)
    rec_match = (ar is None and pr is None) or (
        ar is not None and pr is not None and abs(ar - pr) <= tol)
    notes = []
    if af is not None and pf is None:
        notes.append("实际失败但解析预测为不失败：见子树推广/转发器连锁")
    if pf is not None and af is None:
        notes.append("解析预测失败但实际未失败：缓存命中恰好在变更窗口之外")
    if fail_match and af is not None and pf is not None and abs(af - pf) > 1:
        notes.append(f"起点偏差 {af - pf:+.1f}s")
    if rec_match and ar is not None and pr is not None and abs(ar - pr) > 1:
        notes.append(f"恢复偏差 {ar - pr:+.1f}s")
    return {
        "path": actual["path"], "label": actual["label"],
        "predicted_fail": round(pf, 1) if pf is not None else None,
        "actual_fail": round(af, 1) if af is not None else None,
        "predicted_recovery": round(pr, 1) if pr is not None else None,
        "actual_recovery": round(ar, 1) if ar is not None else None,
        "fail_match": fail_match, "recovery_match": rec_match,
        "fail_delta": round(af - pf, 1) if af is not None and pf is not None else None,
        "recovery_delta": round(ar - pr, 1) if ar is not None and pr is not None else None,
        "notes": notes,
        "held_by": predicted.get("held_by"),
        "layers": predicted.get("layers"),
    }


def predict_and_verify(scenario: Scenario, world=None) -> dict:
    world = world or base_world()
    sim = Simulation(scenario)
    sim.run()
    summ = sim.summary()
    rows = []
    for path_key, actual in summ["paths"].items():
        pred = predict_path(scenario, world, path_key)
        cad = CADENCE.get(world.paths[path_key].endpoint_key, 60.0)
        rows.append(verify_path(actual, pred, cad))
    ok = sum(1 for r in rows if r["fail_match"] and r["recovery_match"])
    return {
        "scenario": scenario.key, "title": scenario.title,
        "summary": summ, "rows": rows,
        "match_rate": round(ok / len(rows), 3) if rows else 1.0,
        "first_fail": summ["first_fail"], "last_recovery": summ["last_recovery"],
        "worst_path": summ["worst_path"],
        "failed_paths": summ["failed_paths"], "total_paths": summ["total_paths"],
    }


# ---------------------------------------------------------------------------
# safe plan
# ---------------------------------------------------------------------------


def safe_change_plan(scenario: Scenario, world=None) -> dict:
    """Add-before-delete with TTL warm-up, then verify the plan by simulation."""
    world = world or base_world()
    z = world.zone(scenario.zone)
    soa_ttl, neg = zone_neg_params(scenario, world)
    max_neg = max_negative_ttl(scenario, world)
    pos_ttl = positive_ttl(scenario, world)
    new_rdata = scenario.new_rdata or scenario.baseline or ""

    plan: List[ChangeOp] = []
    steps: List[dict] = []
    t = 0.0
    waited = 0.0

    # 1. shrink negative TTL first and wait out the old one everywhere
    if max_neg > 60:
        plan.append(ChangeOp(t, "set_negative_ttl", scenario.zone, value=60))
        steps.append({"at": round(t, 1), "action": f"把 {scenario.zone} 的 SOA MINIMUM 从 {neg}s 降到 60s",
                      "why": f"当前最长否定缓存可达 {max_neg}s；先限死未来产生的 NXDOMAIN"})
        old = max_neg
        steps.append({"at": round(t, 1), "action": f"等待 {old}s：旧配置下已经存在的否定缓存全部过期",
                      "why": "主动清理无法到达所有运营商/终端，只能等"})
        t += old
        waited += old
    # 2. lower record TTL and wait for the old positive TTL to drain
    if pos_ttl > 60:
        plan.append(ChangeOp(t, "set_ttl", scenario.zone, scenario.qname,
                             scenario.qtype, value=60))
        steps.append({"at": round(t, 1), "action": f"把 {scenario.qname} 的 TTL 从 {pos_ttl}s 降到 60s",
                      "why": "缩短新旧记录并存窗口"})
        old = pos_ttl
        steps.append({"at": round(t, 1), "action": f"等待 {old}s：让各级缓存里的旧记录过期",
                      "why": "每条解析路径都持有自己的副本"})
        t += old
        waited += old
    # 3. add new record before removing the old one
    plan.append(ChangeOp(t, "add", scenario.zone, scenario.qname,
                         scenario.qtype, new_rdata))
    steps.append({"at": round(t, 1), "action": f"先添加新记录 {new_rdata}",
                  "why": "名字全程存在，任何时刻都不会有查询拿到 NXDOMAIN"})
    # 4. only after the TTL spread has drained, delete the old record
    plan.append(ChangeOp(t + 60, "del", scenario.zone, scenario.qname,
                         scenario.qtype, scenario.baseline or ""))
    steps.append({"at": round(t + 60, 1), "action": "删除旧记录",
                  "why": "删旧记录时所有缓存都已经看到新记录"})
    # 5. restore zone negative TTL
    plan.append(ChangeOp(t + 61, "set_negative_ttl", scenario.zone, value=neg))
    steps.append({"at": round(t + 61, 1), "action": f"恢复 SOA MINIMUM 为 {neg}s",
                  "why": "变更完成，恢复配置"})

    safe = Scenario(key=scenario.key + "-safe",
                    title=scenario.title + "（安全计划）",
                    zone=scenario.zone, qname=scenario.qname, qtype=scenario.qtype,
                    ops=plan, category="安全计划",
                    description="先加后删 + TTL 预热", baseline=scenario.baseline,
                    new_rdata=scenario.new_rdata,
                    bystander_qname=scenario.bystander_qname)
    sim = Simulation(safe)
    sim.run()
    summ = sim.summary()
    bad = [k for k, v in summ["paths"].items()
           if any(o["state"] == STATE_FAIL for o in v["timeline"])]
    stale = [k for k, v in summ["paths"].items()
             if any(o["state"] == STATE_STALE for o in v["timeline"])]
    return {
        "scenario": scenario.key,
        "plan": plan, "plan_text": [o.describe() for o in plan],
        "steps": steps,
        "wait_before_change_s": round(waited, 1),
        "verification": {
            "failed_paths": len(bad), "failed_path_list": bad,
            "stale_paths": len(stale), "stale_path_list": stale,
            "no_negative_served": len(bad) == 0,
            "summary": summ,
        },
        "reasoning": ("先加后删保证名字全程存在；提前把否定 TTL 和记录 TTL 调小并按旧上限等待，"
                      "使旧缓存自然过期。以上序列在模拟器中真实跑过验证。"),
    }


# ---------------------------------------------------------------------------
# diagnosis
# ---------------------------------------------------------------------------


def diagnose(scenario: Scenario, world, observations: Sequence[dict]) -> dict:
    """observations: [{path, failed_at, recovered_at}] -> which layer holds it."""
    world = world or base_world()
    win = name_gone_window(scenario)
    findings = []
    counts: Dict[str, int] = {}
    for ob in observations:
        p = ob.get("path")
        fa, rec = ob.get("failed_at"), ob.get("recovered_at")
        if p not in world.paths:
            findings.append({"path": p, "verdict": "未知路径"})
            continue
        layers = layer_negative_ttls(scenario, world, p)
        if fa is None:
            findings.append({"path": p, "verdict": "该路径没有失败记录"})
            continue
        if rec is None:
            findings.append({"path": p, "failed_at": fa, "duration": None,
                             "hold_layer": None, "confidence": "观测太短",
                             "candidates": layers})
            continue
        duration = rec - fa
        best = min(layers, key=lambda x: abs(x[2] - duration)) if layers else None
        conf = "低"
        if best and best[2]:
            diff = abs(best[2] - duration)
            conf = "高" if diff <= 10 else ("中" if diff <= max(20, duration * 0.1) else "低")
        findings.append({
            "path": p, "failed_at": fa, "recovered_at": rec,
            "duration": round(duration, 1),
            "hold_layer": best[1] if best else None,
            "hold_ttl": best[2] if best else None,
            "confidence": conf,
            "candidates": [{"layer": l, "ttl": t} for _, l, t in layers],
        })
        if best and best[1]:
            counts[best[1]] = counts.get(best[1], 0) + 1
    top = max(counts, key=counts.get) if counts else None
    return {
        "scenario": scenario.key, "title": scenario.title,
        "nxdomain_window": [round(win[0], 1), round(win[1], 1)] if win else None,
        "zone_negative_ttl": zone_neg_params(scenario, world)[1],
        "findings": findings, "conclusion": top, "counts": counts,
    }


# ---------------------------------------------------------------------------
# remediation
# ---------------------------------------------------------------------------


def remediation(scenario: Scenario, world, levels: Sequence[str],
                at: Optional[float] = None) -> dict:
    world = world or base_world()
    win = name_gone_window(scenario)
    flush_at = at if at is not None else ((win[0] + 5) if win else 30.0)
    sim = Simulation(scenario)
    sim._schedule(flush_at, lambda: sim.flush(list(levels)))
    sim.run()
    summ = sim.summary()
    base_sim = Simulation(scenario)
    base_sim.run()
    base = base_sim.summary()
    return {
        "levels": list(levels), "flush_at": round(flush_at, 1),
        "after": {"failed_paths": summ["failed_paths"],
                  "last_recovery": summ["last_recovery"],
                  "first_fail": summ["first_fail"]},
        "baseline": {"failed_paths": base["failed_paths"],
                     "last_recovery": base["last_recovery"],
                     "first_fail": base["first_fail"]},
        "summary": summ, "baseline_summary": base,
        "flushes": summ["flushes"],
    }


FLUSH_COMBOS = [
    ([], "不清理"),
    (["all-resolvers"], "只清递归/转发器缓存"),
    (["os"], "只清终端系统缓存"),
    (["all-resolvers", "os"], "清递归 + 系统缓存"),
    (["all-resolvers", "os", "app"], "清所有可清缓存（应用缓存一般清不到）"),
]


def flush_effect_matrix(scenario: Scenario, world=None, at: Optional[float] = None) -> List[dict]:
    world = world or base_world()
    out = []
    for levels, label in FLUSH_COMBOS:
        r = remediation(scenario, world, levels, at=at)
        out.append({"label": label, "levels": levels,
                    "last_recovery": r["after"]["last_recovery"],
                    "failed_paths": r["after"]["failed_paths"],
                    "baseline_last_recovery": r["baseline"]["last_recovery"],
                    "baseline_failed_paths": r["baseline"]["failed_paths"]})
    return out
