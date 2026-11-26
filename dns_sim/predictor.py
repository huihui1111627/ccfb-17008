"""Independent analytic predictor for cache poisoning and recovery times.

It intentionally does not use the DNS wire codec.  It walks the same configured
cache-policy rules on a lightweight state machine, producing per-query
predictions that are later compared with the packet-level simulator.
"""
from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .cache import CachePolicy
from .model import Environment, Scenario
from .seed import build_environment
from .simulator import summarize_observations
from .topology import PATH_SPECS, PathSpec
from .wire import fqdn


@dataclass
class PEntry:
    owner: str
    qtype: int
    kind: str
    rcode: int
    stored_at: int
    expires_at: int
    stale_until: int
    effective_ttl: int
    scope: str
    soa_minimum: Optional[int] = None
    values: List[str] = field(default_factory=list)
    refresh_pending: bool = False

    def state(self, now: int) -> str:
        if now < self.expires_at:
            return "fresh"
        if now <= self.stale_until and self.stale_until > self.expires_at:
            return "stale"
        return "expired"

    def covers(self, qname: str, qtype: int) -> bool:
        owner = fqdn(self.owner)
        q = fqdn(qname)
        if not (q == owner or (self.scope == "subtree" and q.endswith("." + owner))):
            return False
        return self.kind == "negative" or self.qtype == qtype


@dataclass
class PNode:
    node_id: str
    policy: CachePolicy
    upstream: Any = None
    entries: List[PEntry] = field(default_factory=list)

    def find(self, qname: str, qtype: int, now: int) -> Tuple[Optional[PEntry], str]:
        usable = []
        for e in self.entries:
            if not e.covers(qname, qtype):
                continue
            state = e.state(now)
            if state == "fresh":
                usable.append((0, len(e.owner), e, state))
            elif state == "stale":
                allowed = (e.kind == "positive" and self.policy.serve_stale_positive) or (
                    e.kind == "negative" and self.policy.serve_stale_negative
                )
                if allowed:
                    usable.append((1, len(e.owner), e, state))
        if not usable:
            return None, "miss"
        usable.sort(key=lambda x: (x[0], -x[1]))
        return usable[0][2], usable[0][3]

    def query(self, qname: str, qtype: int, now: int, engine: "PredictionEngine") -> Dict[str, Any]:
        entry, hit = self.find(qname, qtype, now)
        if entry is not None:
            if hit == "stale" and not entry.refresh_pending:
                entry.refresh_pending = True
                engine.schedule_bg(self, entry, qname, qtype, now + self.policy.background_refresh_delay)
            ttl = max(0, entry.expires_at - now) if hit == "fresh" else self.policy.stale_reply_ttl
            return {
                "rcode": entry.rcode,
                "positive": entry.kind == "positive",
                "ttl": ttl,
                "soa_minimum": entry.soa_minimum,
                "served_stale": hit == "stale",
                "values": list(entry.values),
            }

        up = self.upstream.query(qname, qtype, now, engine)
        if up["positive"]:
            base = int(up["ttl"])
            eff = self.policy.clamp_positive(base)
            stale_until = now + eff + self.policy.stale_ttl if self.policy.serve_stale_positive else now + eff
            entry = PEntry(qname, qtype, "positive", 0, now, now + eff, stale_until, eff, "exact", values=list(up.get("values", [])))
            self._replace(qname, qtype, False)
            self.entries.append(entry)
        else:
            # Mirror wire/RFC2308: min(SOA RR TTL, SOA MINIMUM).
            base = min(int(up["ttl"]), int(up.get("soa_minimum") or up["ttl"]))
            if up.get("authority_base") is not None and self.upstream is None:
                base = int(up["authority_base"])
            eff = self.policy.clamp_negative(base)
            stale_until = now + eff + self.policy.stale_ttl if self.policy.serve_stale_negative else now + eff
            entry = PEntry(
                qname,
                qtype,
                "negative",
                up["rcode"],
                now,
                now + eff,
                stale_until,
                eff,
                "subtree" if self.policy.negative_subtree else "exact",
                soa_minimum=up.get("soa_minimum"),
            )
            self._replace(qname, qtype, True)
            self.entries.append(entry)
        return {
            "rcode": entry.rcode,
            "positive": entry.kind == "positive",
            "ttl": entry.effective_ttl,
            "soa_minimum": entry.soa_minimum,
            "served_stale": False,
            "values": list(entry.values),
        }

    def _replace(self, qname: str, qtype: int, negative: bool) -> None:
        if negative:
            self.entries = [e for e in self.entries if not (e.kind == "negative" and e.owner == qname)]
        else:
            self.entries = [
                e for e in self.entries if not (e.kind == "positive" and e.owner == qname and e.qtype == qtype)
            ]

    def bg_refresh(self, entry: PEntry, qname: str, qtype: int, now: int, engine: "PredictionEngine") -> None:
        if not any(e is entry for e in self.entries):
            return
        entry.refresh_pending = False
        up = self.upstream.query(qname, qtype, now, engine)
        if up["positive"]:
            eff = self.policy.clamp_positive(int(up["ttl"]))
            stale_until = now + eff + self.policy.stale_ttl if self.policy.serve_stale_positive else now + eff
            new = PEntry(qname, qtype, "positive", 0, now, now + eff, stale_until, eff, "exact", values=list(up.get("values", [])))
            self._replace(qname, qtype, False)
            self.entries.append(new)
        else:
            base = min(int(up["ttl"]), int(up.get("soa_minimum") or up["ttl"]))
            eff = self.policy.clamp_negative(base)
            stale_until = now + eff + self.policy.stale_ttl if self.policy.serve_stale_negative else now + eff
            new = PEntry(
                qname, qtype, "negative", up["rcode"], now, now + eff, stale_until, eff,
                "subtree" if self.policy.negative_subtree else "exact", soa_minimum=up.get("soa_minimum")
            )
            self._replace(qname, qtype, True)
            self.entries.append(new)


@dataclass
class PAuthority:
    env: Environment

    def query(self, qname: str, qtype: int, now: int, engine: "PredictionEngine") -> Dict[str, Any]:
        result = self.env.lookup(qname, "A")
        if result.kind == "answer":
            ttl = min(r.ttl for r in result.records if r.rtype == "A")
            return {"rcode": 0, "positive": True, "ttl": ttl, "values": [r.value for r in result.records if r.rtype == "A"]}
        assert result.zone is not None
        z = result.zone
        soa_ttl = z.soa_ttl if z.explicit_negative_ttl is None else max(z.soa_ttl, z.negative_ttl)
        soa_min = z.minimum if z.explicit_negative_ttl is None else z.negative_ttl
        return {
            "rcode": 3 if result.kind == "nxdomain" else 0,
            "positive": False,
            "ttl": soa_ttl,
            "soa_minimum": soa_min,
            "authority_base": z.negative_ttl,
            "values": [],
        }


class PredictionEngine:
    def __init__(self, scenario: Scenario, spec: PathSpec) -> None:
        self.scenario = scenario
        self.spec = spec
        self.env = build_environment()
        self.authority = PAuthority(self.env)
        self.nodes: List[PNode] = []
        upstream: Any = self.authority
        for policy_id in reversed(spec.layers):
            from .topology import POLICIES

            node = PNode(f"pred-{spec.id}-{policy_id}", POLICIES[policy_id], upstream)
            self.nodes.append(node)
            upstream = node
        self.nodes.reverse()  # edge first
        # Re-link in edge-to-core order.
        for i, node in enumerate(self.nodes):
            node.upstream = self.nodes[i + 1] if i + 1 < len(self.nodes) else self.authority
        self.heap: List[Tuple[int, int, str, Any]] = []
        self.seq = 0
        self.observations: List[Dict[str, Any]] = []

    def push(self, t: int, kind: str, payload: Any) -> None:
        self.seq += 1
        heapq.heappush(self.heap, (int(t), self.seq, kind, payload))

    def schedule_bg(self, node: PNode, entry: PEntry, qname: str, qtype: int, at: int) -> None:
        self.push(at, "bg", (node, entry, qname, qtype))

    def query_names(self) -> List[str]:
        return [self.scenario.target] + list(self.scenario.probe_names)

    def run(self) -> List[Dict[str, Any]]:
        start = -self.scenario.warmup
        for op in self.scenario.ops:
            self.push(op.at, "mutation", op)
        for t in self.spec.query_times(start, self.scenario.horizon):
            for qname in self.query_names():
                self.push(t, "query", qname)

        while self.heap:
            t, _, kind, payload = heapq.heappop(self.heap)
            if kind == "mutation":
                self.env.apply(payload, t)
            elif kind == "bg":
                node, entry, qname, qtype = payload
                node.bg_refresh(entry, qname, 1, t, self)
            else:
                qname = payload
                result = self.nodes[0].query(qname, 1, t, self)
                values = result.get("values", [])
                dns_ok = result["positive"]
                desired = self.scenario.desired_value
                if not dns_ok:
                    target_state = "nxdomain" if result["rcode"] == 3 else "no_data"
                elif desired is None:
                    target_state = "answer"
                elif values and all(v == desired for v in values):
                    target_state = "fresh"
                elif desired in values:
                    target_state = "mixed"
                else:
                    target_state = "stale_only"
                service_ok = dns_ok
                if (
                    service_ok
                    and self.scenario.old_backend_down_at is not None
                    and t >= self.scenario.old_backend_down_at
                    and target_state == "stale_only"
                ):
                    service_ok = False
                self.observations.append(
                    {
                        "time": t,
                        "qname": qname,
                        "path_id": self.spec.id,
                        "rcode": result["rcode"],
                        "dns_ok": dns_ok,
                        "service_ok": service_ok,
                        "target_state": target_state,
                        "served_stale": result.get("served_stale", False),
                    }
                )
        self.observations.sort(key=lambda o: (o["time"], o["qname"]))
        return self.observations


def predict_scenario(scenario: Scenario) -> Dict[str, Any]:
    specs = [s for s in PATH_SPECS if not scenario.path_ids or s.id in scenario.path_ids]
    paths: Dict[str, Any] = {}
    for spec in specs:
        engine = PredictionEngine(scenario, spec)
        obs = engine.run()
        paths[spec.id] = {
            "observations": obs,
            "dns": summarize_observations(obs, scenario.target, "dns_ok"),
            "service": summarize_observations(obs, scenario.target, "service_ok"),
        }
    return {"scenario_id": scenario.id, "paths": paths}


def compare_predictions(actual_report: Dict[str, Any], predicted_report: Dict[str, Any]) -> Dict[str, Any]:
    mismatches: List[Dict[str, Any]] = []
    compared = 0
    summary_mismatches: List[Dict[str, Any]] = []
    for pid, actual_path in actual_report["paths"].items():
        pred_path = predicted_report["paths"].get(pid)
        if not pred_path:
            continue
        pred_map = {(o["time"], o["qname"]): o for o in pred_path["observations"]}
        for ao in actual_path["observations"]:
            po = pred_map.get((ao["time"], ao["qname"]))
            compared += 1
            if po is None:
                mismatches.append({"path": pid, "time": ao["time"], "qname": ao["qname"], "issue": "missing prediction"})
                continue
            for field_name in ("dns_ok", "service_ok", "target_state"):
                if ao[field_name] != po[field_name]:
                    mismatches.append(
                        {
                            "path": pid,
                            "time": ao["time"],
                            "qname": ao["qname"],
                            "field": field_name,
                            "actual": ao[field_name],
                            "predicted": po[field_name],
                        }
                    )
                    break
        for kind in ("dns", "service"):
            a = actual_path[kind]
            p = pred_path[kind]
            for field_name in ("first_failure", "recovery", "affected"):
                if a[field_name] != p[field_name]:
                    summary_mismatches.append(
                        {"path": pid, "kind": kind, "field": field_name, "actual": a[field_name], "predicted": p[field_name]}
                    )
    return {
        "compared_queries": compared,
        "mismatch_count": len(mismatches),
        "summary_mismatch_count": len(summary_mismatches),
        "mismatches": mismatches[:50],
        "summary_mismatches": summary_mismatches[:50],
        "perfect": not mismatches and not summary_mismatches,
    }
