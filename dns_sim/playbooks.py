"""Safe-change planning and active-cache remediation simulations."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .model import ChangeOp, Scenario
from .predictor import compare_predictions, predict_scenario
from .seed import build_environment
from .simulator import PathSimulator, summarize_observations
from .topology import PATH_SPECS, POLICIES, path_catalog

LAYER_ORDER = ["app", "os", "router", "forwarder", "recursor"]


def compute_safe_lead(target: str = "www.apexdemo.cn", low_ttl: int = 30, low_negative: int = 10) -> Dict[str, Any]:
    env = build_environment()
    zone = env.zone_for(target)
    if zone is None:
        raise KeyError(target)
    records = env.lookup(target, "A").records
    if not records:
        raise KeyError(f"{target} has no A record")
    old_positive = max(r.ttl for r in records)
    old_negative = zone.negative_ttl

    path_details = []
    global_positive_lead = 0
    global_post_add_wait = 0
    global_negative_lead = 0

    for spec in PATH_SPECS:
        advertised_old = old_positive
        advertised_low = low_ttl
        old_effs = []
        low_effs = []
        neg_effs = []
        soa_min_field = zone.minimum if zone.explicit_negative_ttl is None else old_negative
        neg_advertised: Optional[int] = None
        for policy_id in reversed(spec.layers):
            pol = POLICIES[policy_id]
            old_eff = pol.clamp_positive(advertised_old)
            low_eff = pol.clamp_positive(advertised_low)
            old_effs.append({"policy_id": policy_id, "label": pol.label, "effective_ttl": old_eff})
            low_effs.append({"policy_id": policy_id, "label": pol.label, "effective_ttl": low_eff})
            advertised_old = old_eff
            advertised_low = low_eff

            if neg_advertised is None:
                neg_eff = pol.clamp_negative(old_negative)
            else:
                neg_base = min(neg_advertised, soa_min_field)
                neg_eff = pol.clamp_negative(neg_base)
            neg_effs.append({"policy_id": policy_id, "label": pol.label, "effective_negative_ttl": neg_eff})
            neg_advertised = neg_eff

        bg_delay = max(
            (POLICIES[pid].background_refresh_delay for pid in spec.layers if POLICIES[pid].serve_stale_positive),
            default=0,
        )
        pos_lead = max(x["effective_ttl"] for x in old_effs) + spec.interval + bg_delay + 1
        post_add = max(x["effective_ttl"] for x in low_effs) + spec.interval + bg_delay + 1
        neg_lead = max(x["effective_negative_ttl"] for x in neg_effs) + spec.interval + 1
        global_positive_lead = max(global_positive_lead, pos_lead)
        global_post_add_wait = max(global_post_add_wait, post_add)
        global_negative_lead = max(global_negative_lead, neg_lead)
        path_details.append(
            {
                "path_id": spec.id,
                "label": spec.label,
                "interval": spec.interval,
                "positive_lead_s": pos_lead,
                "post_add_wait_s": post_add,
                "negative_lead_if_poisoned_s": neg_lead,
                "old_levels": old_effs,
                "low_levels": low_effs,
            }
        )

    limiting = sorted(path_details, key=lambda x: -x["positive_lead_s"])[:5]
    return {
        "target": target,
        "zone": zone.name,
        "old_positive_ttl": old_positive,
        "old_negative_ttl": old_negative,
        "low_ttl": low_ttl,
        "low_negative": low_negative,
        "advance_seconds": global_positive_lead,
        "advance_minutes": round(global_positive_lead / 60, 1),
        "post_add_wait_seconds": global_post_add_wait,
        "post_add_wait_minutes": round(global_post_add_wait / 60, 1),
        "negative_lead_if_already_poisoned_seconds": global_negative_lead,
        "limiting_paths": limiting,
        "formula": "提前量=max(各级对旧 TTL clamp 后的有效缓存时长)+最大查询间隔+stale 后台刷新延迟+1s；加新记录后再等一轮低 TTL 收敛，然后才删旧记录。",
    }


def build_and_verify_safe_plan(
    target: str = "www.apexdemo.cn",
    new_value: str = "203.0.113.250",
    low_ttl: int = 30,
    low_negative: int = 10,
) -> Dict[str, Any]:
    lead_info = compute_safe_lead(target, low_ttl, low_negative)
    env = build_environment()
    old = env.lookup(target, "A").records[0].value
    zone = env.zone_for(target).name
    tune_at = 0
    add_at = lead_info["advance_seconds"]
    delete_at = add_at + lead_info["post_add_wait_seconds"]
    scenario = Scenario(
        id="safe-plan-verification",
        title="安全变更：先降 TTL，再先加后删",
        category="安全方案验证",
        target=target,
        old_value=old,
        desired_value=new_value,
        warmup=14400,
        horizon=delete_at + 7200,
        description="动态生成的安全变更验证剧本",
        ops=[
            ChangeOp(tune_at, "set_ttl", target, ttl=low_ttl, note="调小正向 TTL"),
            ChangeOp(tune_at, "set_negative_ttl", zone, ttl=low_negative, note="调小 SOA MINIMUM"),
            ChangeOp(add_at, "add", target, value=new_value, ttl=low_ttl, note="先加新 A，旧 A 保留"),
            ChangeOp(delete_at, "delete", target, value=old, note="确认收敛后删旧 A"),
        ],
        tags=["safe-plan"],
    )

    # Run packet-level simulation for every path.
    path_results = {}
    actual_paths = {}
    total_queries = 0
    nxdomain_count = 0
    dns_failure_count = 0
    for spec in PATH_SPECS:
        sim = PathSimulator(scenario, spec)
        run = sim.run()
        obs = run.dicts()
        target_obs = [o for o in obs if o["qname"] == target]
        total_queries += len(target_obs)
        nxdomain_count += sum(1 for o in target_obs if o["rcode"] == 3)
        dns_failure_count += sum(1 for o in target_obs if not o["dns_ok"])
        dns_summary = summarize_observations(obs, target, "dns_ok")
        service_summary = summarize_observations(obs, target, "service_ok")
        path_results[spec.id] = dns_summary
        actual_paths[spec.id] = {
            "observations": obs,
            "dns": dns_summary,
            "service": service_summary,
        }

    predicted = predict_scenario(scenario)
    actual_report = {"paths": actual_paths}
    comparison = compare_predictions(actual_report, predicted)

    return {
        "lead": lead_info,
        "steps": [
            {"at": tune_at, "action": f"把 {target} 的 A TTL 调到 {low_ttl}s，把 {zone} 的 SOA MINIMUM/否定 TTL 调到 {low_negative}s"},
            {"at": add_at, "action": f"等待 {lead_info['advance_minutes']} 分钟后，加入新 A {new_value}；保留旧 A {old}"},
            {"at": delete_at, "action": f"再等 {lead_info['post_add_wait_minutes']} 分钟，确认解析到新 RRSet 后删除旧 A"},
            {"at": delete_at, "action": "旧 IP 上的服务/连接池建议继续保留至少一个低 TTL 周期，避免仍持有混合/旧 RRSet 的客户端中断"},
        ],
        "verification": {
            "paths": len(PATH_SPECS),
            "target_queries": total_queries,
            "nxdomain_responses": nxdomain_count,
            "dns_failures": dns_failure_count,
            "zero_nxdomain": nxdomain_count == 0 and dns_failure_count == 0,
            "prediction_perfect": comparison["perfect"],
            "prediction_mismatches": comparison["mismatch_count"] + comparison["summary_mismatch_count"],
        },
        "path_summaries": path_results,
        "scenario": scenario.to_dict(),
    }


def purge_catalog() -> List[Dict[str, Any]]:
    out = []
    for pid, pol in POLICIES.items():
        out.append(
            {
                "policy_id": pid,
                "label": pol.label,
                "layer": pol.layer,
                "negative_subtree": pol.negative_subtree,
                "negative_bounds": [pol.negative_min_ttl, pol.negative_max_ttl],
                "positive_bounds": [pol.positive_min_ttl, pol.positive_max_ttl],
                "serve_stale_positive": pol.serve_stale_positive,
                "serve_stale_negative": pol.serve_stale_negative,
                "purge": pol.purge.to_dict() if pol.purge else None,
            }
        )
    return out


def _variant_events(variant: str, purge_at: int) -> List[Dict[str, Any]]:
    if variant == "wait_only":
        return []
    if variant == "endpoint":
        layers = ["app", "os"]
    elif variant == "shared":
        layers = ["router", "forwarder", "recursor"]
    elif variant == "all":
        layers = ["app", "os", "router", "forwarder", "recursor"]
    elif variant == "recursor_only":
        layers = ["recursor"]
    else:
        layers = []
    return [{"at": purge_at, "layer": layer} for layer in layers]


def simulate_remediation(scenario: Scenario, purge_at: Optional[int] = None) -> Dict[str, Any]:
    # Restore is already represented by the scenario's later add op. Choose a
    # purge time after that restore unless the caller specifies otherwise.
    add_times = [op.at for op in scenario.ops if op.action in {"add", "replace", "repoint"}]
    restore_at = max(add_times) if add_times else 0
    if purge_at is None:
        purge_at = restore_at + 300

    variants = {}
    for variant in ["wait_only", "endpoint", "recursor_only", "shared", "all"]:
        events = _variant_events(variant, purge_at)
        rows = []
        for spec in PATH_SPECS:
            sim = PathSimulator(scenario, spec, purge_events=events)
            run = sim.run()
            obs = run.dicts()
            dns = summarize_observations(obs, scenario.target, "dns_ok")
            baseline_recovery = None
            # Wait-only variant itself is baseline. For other variants, compute
            # baseline separately below; here store raw recovery.
            purged_recovery = dns["recovery"]
            after_purge = None if purged_recovery is None else max(0, purged_recovery - purge_at)
            rows.append(
                {
                    "path_id": spec.id,
                    "label": spec.label,
                    "region": spec.region,
                    "affected": dns["affected"],
                    "first_failure": dns["first_failure"],
                    "recovery": purged_recovery,
                    "seconds_after_purge": after_purge,
                    "unresolved": dns["unresolved"],
                    "purge_ops": sim.purge_results,
                }
            )
        affected_rows = [r for r in rows if r["affected"]]
        recoveries = [r["recovery"] for r in affected_rows if r["recovery"] is not None]
        variants[variant] = {
            "rows": rows,
            "affected_path_count": len(affected_rows),
            "recovered_path_count": len(recoveries),
            "worst_recovery": max(recoveries) if recoveries else None,
            "worst_seconds_after_purge": max((r["seconds_after_purge"] or 0) for r in affected_rows) if affected_rows else 0,
        }

    baseline_rows = {r["path_id"]: r for r in variants["wait_only"]["rows"]}
    for variant, data in variants.items():
        if variant == "wait_only":
            continue
        for row in data["rows"]:
            base = baseline_rows[row["path_id"]]
            row["baseline_recovery"] = base["recovery"]
            if row["recovery"] is not None and base["recovery"] is not None:
                row["improvement_seconds"] = max(0, base["recovery"] - row["recovery"])
            else:
                row["improvement_seconds"] = None

    recommendations = [
        "先确认权威区域已恢复且 SOA/NS 正确，否则清缓存后只会再次拿到否定应答。",
        "优先清运营商/公共递归、企业转发器和中心递归；这些是共享阻塞点。普通网站管理员通常只能提交 flush 工单或等待 TTL。",
        "其次通过 MDM/脚本清理 OS 缓存：Windows `ipconfig /flushdns`，macOS `dscacheutil -flushcache && killall -HUP mDNSResponder`，Linux `resolvectl flush-caches`。",
        "最后处理浏览器和自研 App：重启浏览器/App、清除主机缓存，或由 App 配置中心/MDM 触发刷新；只清本机 App 而上游仍持 NXDOMAIN 会立刻再次中毒。",
        "子树推广画像需要按被删名称及其父名称执行 flush，必要时同时清理 `qname` 与上级 zone cut。",
    ]
    return {
        "scenario_id": scenario.id,
        "restore_at": restore_at,
        "purge_at": purge_at,
        "variants": variants,
        "catalog": purge_catalog(),
        "recommendations": recommendations,
        "paths": path_catalog(),
    }
