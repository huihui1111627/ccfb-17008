"""Reverse inference: failure timestamps -> likely negative-cache owner level."""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Optional

from .model import Scenario
from .simulator import PathSimulator, run_scenario
from .topology import PATH_SPECS, PathSpec, POLICIES


def normalize_records(raw_records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for r in raw_records:
        t = r.get("time", r.get("timestamp", r.get("t")))
        if t is None:
            continue
        try:
            t = int(t)
        except (TypeError, ValueError):
            continue
        item = dict(r)
        item["time"] = t
        if "path_id" not in item and r.get("path"):
            item["path_id"] = r["path"]
        out.append(item)
    return sorted(out, key=lambda x: x["time"])


def negative_intervals(scenario: Scenario, spec: PathSpec) -> List[Dict[str, Any]]:
    sim = PathSimulator(scenario, spec)
    sim.run(capture_all_traces=True)
    intervals: List[Dict[str, Any]] = []
    for e in sim.all_traces:
        if e.get("action") != "STORE_NEGATIVE":
            continue
        intervals.append(
            {
                "path_id": spec.id,
                "level_id": e.get("level_id"),
                "level_label": e.get("level_label"),
                "layer": e.get("layer"),
                "stored_at": int(e["time"]),
                "expires_at": int(e["expires_at"]),
                "fresh_end": int(e["expires_at"]),
                "stale_until": int(e.get("stale_until", e["expires_at"])),
                "scope": e.get("scope", "exact"),
                "effective_ttl": e.get("effective_negative_ttl"),
                "base_ttl": e.get("base_negative_ttl"),
            }
        )
    return intervals


LAYER_RANK = {"app": 0, "os": 1, "router": 2, "forwarder": 3, "recursor": 4}


def _interval_covers(interval: Dict[str, Any], t: int) -> bool:
    # Failure can continue through stale-serve windows only if configured; the
    # recorded stale_until already encodes that policy.
    return interval["stored_at"] <= t <= interval["stale_until"]


def infer_from_records(
    scenario: Scenario,
    raw_records: List[Dict[str, Any]],
    actual_report: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    records = normalize_records(raw_records)
    if not records:
        return {"records": 0, "suspects": [], "level_rollup": [], "explanation": "没有可用记录。"}

    report = actual_report or run_scenario(scenario)
    labeled: Dict[str, List[int]] = defaultdict(list)
    unlabeled_times: List[int] = []
    for r in records:
        pid = r.get("path_id")
        if pid and pid in report["paths"]:
            labeled[pid].append(int(r["time"]))
        else:
            unlabeled_times.append(int(r["time"]))

    suspects: List[Dict[str, Any]] = []
    specs_by_id = {s.id: s for s in PATH_SPECS}

    def evaluate_path(pid: str, times: List[int], labeled_path: bool) -> None:
        spec = specs_by_id[pid]
        intervals = negative_intervals(scenario, spec)
        by_level: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for iv in intervals:
            by_level[iv["level_id"]].append(iv)
        for level_id, ivs in by_level.items():
            hits = []
            for t in times:
                covering = [iv for iv in ivs if _interval_covers(iv, t)]
                if covering:
                    iv = max(covering, key=lambda x: x["expires_at"])
                    hits.append((t, iv))
            if not hits:
                continue
            used = [iv for _, iv in hits]
            latest_expiry = max(iv["expires_at"] for iv in used)
            earliest_store = min(iv["stored_at"] for iv in used)
            latest_store = max(iv["stored_at"] for iv in used)
            level_label = used[-1]["level_label"]
            layer = used[-1]["layer"]
            support = len(hits) / max(1, len(times))
            observed_recovery = report["paths"].get(pid, {}).get("dns", {}).get("recovery")
            expiry_error = None
            if observed_recovery is not None:
                expiry_error = abs(latest_expiry - observed_recovery)
            confidence = round(
                min(0.98, 0.35 + 0.45 * support + 0.1 * (LAYER_RANK.get(layer, 0) / 4) + (0.1 if expiry_error is not None and expiry_error <= max(spec.interval, 60) else 0)),
                3,
            )
            reasons = [
                f"{len(hits)}/{len(times)} 条记录时刻落在该层否定缓存有效期内",
                f"否定条目约在 t={earliest_store}~{latest_store}s 写入，最晚过期 t={latest_expiry}s",
            ]
            if used[-1]["scope"] == "subtree":
                reasons.append("该层启用了子树推广，影响范围可能大于被删 QNAME")
            if observed_recovery is not None:
                reasons.append(f"该路径实际首次成功查询为 t={observed_recovery}s")
            suspects.append(
                {
                    "path_id": pid,
                    "path_label": spec.label,
                    "region": spec.region,
                    "level_id": level_id,
                    "level_label": level_label,
                    "layer": layer,
                    "layer_depth": LAYER_RANK.get(layer, 0),
                    "labeled_path": labeled_path,
                    "records_explained": len(hits),
                    "records_in_group": len(times),
                    "support": round(support, 3),
                    "confidence": confidence,
                    "earliest_stored_at": earliest_store,
                    "latest_stored_at": latest_store,
                    "latest_expires_at": latest_expiry,
                    "scope": used[-1]["scope"],
                    "effective_ttl": used[-1]["effective_ttl"],
                    "observed_recovery": observed_recovery,
                    "expiry_to_recovery_error_s": expiry_error,
                    "reasons": reasons,
                }
            )

    for pid, times in labeled.items():
        evaluate_path(pid, sorted(set(times)), True)

    if unlabeled_times:
        unique_times = sorted(set(unlabeled_times))
        candidate_pids = scenario.path_ids or list(specs_by_id)
        for pid in candidate_pids:
            if pid in labeled:
                continue
            evaluate_path(pid, unique_times, False)

    # Prefer complete support, then labeled paths, then deeper shared caches.
    suspects.sort(
        key=lambda x: (
            -x["support"],
            -int(x["labeled_path"]),
            -x["records_explained"],
            -x["layer_depth"],
            -x["latest_expires_at"],
        )
    )

    rollup_map: Dict[str, Dict[str, Any]] = {}
    for s in suspects:
        key = s["level_label"]
        item = rollup_map.setdefault(
            key,
            {"level_label": key, "layer": s["layer"], "path_count": 0, "best_confidence": 0, "max_expires_at": -10**18, "subtree": False},
        )
        item["path_count"] += 1
        item["best_confidence"] = max(item["best_confidence"], s["confidence"])
        item["max_expires_at"] = max(item["max_expires_at"], s["latest_expires_at"])
        item["subtree"] = item["subtree"] or s["scope"] == "subtree"
    rollup = sorted(rollup_map.values(), key=lambda x: (-x["best_confidence"], -x["path_count"]))

    critical_by_path: Dict[str, Dict[str, Any]] = {}
    for s in suspects:
        pid = s["path_id"]
        current = critical_by_path.get(pid)
        if current is None or (s["support"], s["latest_expires_at"]) > (
            current["support"],
            current["latest_expires_at"],
        ):
            critical_by_path[pid] = s

    likely = suspects[:30]
    return {
        "record_count": len(records),
        "labeled_path_groups": {k: len(v) for k, v in labeled.items()},
        "suspects": likely,
        "critical_by_path": list(critical_by_path.values()),
        "level_rollup": rollup[:10],
        "method": "枚举各路径在权威 NXDOMAIN 窗口内可能写入的 SOA 否定条目，按策略 clamp 得到有效期，再与每条失败时间做覆盖匹配。",
    }


def sample_failure_records(scenario: Scenario, per_path: int = 4) -> List[Dict[str, Any]]:
    report = run_scenario(scenario)
    records: List[Dict[str, Any]] = []
    for pid, p in report["paths"].items():
        failed = [o for o in p["observations"] if o["qname"] == scenario.target and not o["dns_ok"]]
        if not failed:
            continue
        # Take early, middle and late failures so inference sees persistence.
        if len(failed) <= per_path:
            chosen = failed
        else:
            step = len(failed) / per_path
            chosen = [failed[int(i * step)] for i in range(per_path)]
        for o in chosen:
            records.append(
                {
                    "time": o["time"],
                    "path_id": pid,
                    "qname": o["qname"],
                    "region": p["spec"]["region"],
                    "user_message": "浏览器/App 提示域名不存在或无法连接",
                }
            )
    return sorted(records, key=lambda x: (x["time"], x["path_id"]))
