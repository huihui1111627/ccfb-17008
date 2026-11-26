"""Deterministic event-driven runner that exchanges real DNS wire packets."""
from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .model import Scenario
from .net import ResolveContext, WireBus
from .nodes import CacheNode
from .seed import build_environment
from .servers import AuthorityEndpoint, RootEndpoint, TldEndpoint
from .topology import PATH_SPECS, PathSpec, build_path
from .wire import TYPE_A, Message


@dataclass
class Observation:
    time: int
    qname: str
    path_id: str
    rcode: int
    rcode_name: str
    dns_ok: bool
    service_ok: bool
    target_state: str
    answers: List[str]
    desired_value: Optional[str]
    served_stale: bool
    blocker_level: Optional[str]
    actions: List[str]
    wire_count: int
    wire_bytes: int
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class PathRun:
    path_id: str
    observations: List[Observation] = field(default_factory=list)
    background_events: List[Dict[str, Any]] = field(default_factory=list)

    def dicts(self) -> List[Dict[str, Any]]:
        return [o.to_dict() for o in self.observations]


class PathSimulator:
    def __init__(
        self,
        scenario: Scenario,
        spec: PathSpec,
        record_bus: bool = False,
        purge_events: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        self.scenario = scenario
        self.spec = spec
        self.purge_events = purge_events or []
        self.purge_results: List[Dict[str, Any]] = []
        self.env = build_environment()
        self.auth = AuthorityEndpoint(self.env)
        self.address_book: Dict[str, Any] = {self.auth.address: self.auth}
        tlds = sorted({z.name.rstrip(".").split(".")[-1] + "." for z in self.env.zones.values()})
        tld_map: Dict[str, Tuple[str, str]] = {}
        for i, tld in enumerate(tlds):
            srv = TldEndpoint(tld, self.env, self.auth.ns_name, self.auth.address, i)
            self.address_book[srv.address] = srv
            tld_map[tld] = (f"a.nic.{tld}", srv.address)
        self.root = RootEndpoint(tld_map)
        self.address_book[self.root.address] = self.root
        self.path = build_path(spec, self.root)
        self.bus = WireBus(self.address_book, record_packets=record_bus)
        self.heap: List[Tuple[int, int, str, Any]] = []
        self.seq = 0
        self.now = -scenario.warmup
        self.run_result = PathRun(spec.id)
        self.all_traces: List[Dict[str, Any]] = []

    def _push(self, at: int, kind: str, payload: Any) -> None:
        self.seq += 1
        heapq.heappush(self.heap, (int(at), self.seq, kind, payload))

    def schedule_background_refresh(
        self, node: CacheNode, qname: str, qtype: int, delay: int, entry: Any
    ) -> None:
        self._push(self.now + int(delay), "background", (node, qname, qtype, entry))

    def query_names(self) -> List[str]:
        return [self.scenario.target] + list(self.scenario.probe_names)

    def initialize(self) -> None:
        start = -self.scenario.warmup
        end = self.scenario.horizon
        for op in self.scenario.ops:
            self._push(op.at, "mutation", op)
        # Deep/shared caches first is the recommended purge order.
        layer_order = {"recursor": 4, "forwarder": 3, "router": 2, "os": 1, "app": 0}
        for pe in sorted(self.purge_events, key=lambda x: -layer_order.get(x.get("layer", ""), 0)):
            self._push(int(pe["at"]), "purge", pe)
        times = self.spec.query_times(start, end)
        for t in times:
            for qname in self.query_names():
                self._push(t, "query", qname)

    def run(self, stop_at: Optional[int] = None, capture_all_traces: bool = False) -> PathRun:
        self.initialize()
        while self.heap:
            t, _, kind, payload = heapq.heappop(self.heap)
            if stop_at is not None and t > stop_at:
                break
            self.now = t
            if kind == "mutation":
                self.env.apply(payload, t)
            elif kind == "purge":
                self.execute_purge(t, payload)
            elif kind == "query":
                obs = self.execute_query(t, payload, capture_trace=capture_all_traces)
                self.run_result.observations.append(obs)
            elif kind == "background":
                node, qname, qtype, entry = payload
                ctx = ResolveContext(now=t, path_id=self.spec.id, sim=self, bus=self.bus)
                node.background_refresh(qname, qtype, entry, ctx)
                self.run_result.background_events.append(
                    {"time": t, "node": node.id, "policy": node.policy.label, "trace": ctx.trace}
                )
                if capture_all_traces:
                    self.all_traces.extend(ctx.trace)
        self.run_result.observations.sort(key=lambda o: (o.time, o.qname))
        return self.run_result

    def execute_query(self, t: int, qname: str, capture_trace: bool = False) -> Observation:
        ctx = ResolveContext(now=t, path_id=self.spec.id, sim=self, bus=self.bus)
        request = Message.query(qname, TYPE_A)
        error = None
        try:
            response = self.bus.exchange(
                request, sender_id="user-stub", receiver=self.path.nodes[0], ctx=ctx
            )
        except Exception as exc:  # Keep batch runs alive and surface the failed path.
            error = f"{type(exc).__name__}: {exc}"
            response = Message(qr=1, rcode=2)

        a_values = [rr.parsed for rr in response.answers if rr.rtype == TYPE_A and isinstance(rr.parsed, str)]
        dns_ok = response.rcode == 0 and bool(a_values)
        desired = self.scenario.desired_value
        if not dns_ok:
            if response.rcode == 3:
                target_state = "nxdomain"
            elif response.rcode == 0:
                target_state = "no_data"
            else:
                target_state = "dns_error"
        elif desired is None:
            target_state = "answer"
        elif a_values and all(v == desired for v in a_values):
            target_state = "fresh"
        elif desired in a_values:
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

        negative_hits = [e for e in ctx.trace if e.get("action", "").startswith("HIT_") and e.get("kind") == "negative"]
        blocker = negative_hits[0]["level_label"] if negative_hits else None
        served_stale = any(e.get("action") == "HIT_STALE" for e in ctx.trace)
        actions = [
            f"{e.get('level_label', e.get('level_id', '?'))}:{e.get('action')}"
            for e in ctx.trace
            if e.get("action")
        ]
        if capture_trace:
            self.all_traces.extend(ctx.trace)
        return Observation(
            time=t,
            qname=qname,
            path_id=self.spec.id,
            rcode=response.rcode,
            rcode_name=response.rcode_name,
            dns_ok=dns_ok,
            service_ok=service_ok,
            target_state=target_state,
            answers=a_values,
            desired_value=desired,
            served_stale=served_stale,
            blocker_level=blocker,
            actions=actions,
            wire_count=ctx.wire_count,
            wire_bytes=ctx.wire_bytes,
            error=error,
        )

    def execute_purge(self, t: int, payload: Dict[str, Any]) -> None:
        qname = payload.get("qname") or self.scenario.target
        removed_total = 0
        matched_nodes = []
        for node in self.path.nodes:
            if payload.get("layer") and node.layer != payload["layer"]:
                continue
            if payload.get("policy_id") and node.policy.id != payload["policy_id"]:
                continue
            if payload.get("node_id") and node.id != payload["node_id"]:
                continue
            removed = node.purge(qname, subtree=True, covering=True, now=t)
            removed_total += removed
            matched_nodes.append(
                {"node_id": node.id, "label": node.policy.label, "layer": node.layer, "removed": removed}
            )
        result = {"time": t, "selector": payload, "qname": qname, "removed": removed_total, "nodes": matched_nodes}
        self.purge_results.append(result)

    def cache_snapshot(self, now: int) -> List[Dict[str, Any]]:
        out = []
        for node in self.path.nodes:
            out.append(
                {
                    "node_id": node.id,
                    "layer": node.layer,
                    "label": node.policy.label,
                    "policy": node.policy.to_dict(),
                    "entries": node.snapshot(now),
                    "purge_log": node.purge_log,
                }
            )
        return out


def summarize_observations(observations: List[Dict[str, Any]], qname: Optional[str] = None, key: str = "dns_ok") -> Dict[str, Any]:
    obs = [o for o in observations if qname is None or o["qname"] == qname]
    obs.sort(key=lambda o: o["time"])
    runs: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    last_failure_time: Optional[int] = None
    for o in obs:
        failed = not o[key]
        if failed:
            last_failure_time = o["time"]
            if current is None:
                current = {"start": o["time"], "last_failure": o["time"], "recovery": None, "observations": 0}
            current["last_failure"] = o["time"]
            current["observations"] += 1
        elif current is not None:
            current["recovery"] = o["time"]
            current["duration_to_recovery_query"] = o["time"] - current["start"]
            runs.append(current)
            current = None
    if current is not None:
        current["duration_to_recovery_query"] = None
        runs.append(current)

    affected = bool(runs)
    first = runs[0]["start"] if runs else None
    recoveries = [r["recovery"] for r in runs if r["recovery"] is not None]
    recovery = recoveries[-1] if recoveries and len(recoveries) == len(runs) else None
    unresolved = any(r["recovery"] is None for r in runs)
    return {
        "key": key,
        "qname": qname,
        "affected": affected,
        "first_failure": first,
        "recovery": recovery,
        "last_failure": last_failure_time,
        "unresolved": unresolved,
        "runs": [{k: v for k, v in r.items()} for r in runs],
        "query_count": len(obs),
        "failed_query_count": sum(1 for o in obs if not o[key]),
    }


def run_path(scenario: Scenario, spec: PathSpec, stop_at: Optional[int] = None) -> PathSimulator:
    sim = PathSimulator(scenario, spec)
    sim.run(stop_at=stop_at)
    return sim


def run_scenario(scenario: Scenario) -> Dict[str, Any]:
    specs = [s for s in PATH_SPECS if not scenario.path_ids or s.id in scenario.path_ids]
    paths: Dict[str, Any] = {}
    for spec in specs:
        sim = PathSimulator(scenario, spec)
        run = sim.run()
        obs = run.dicts()
        target_summary = summarize_observations(obs, scenario.target, "dns_ok")
        service_summary = summarize_observations(obs, scenario.target, "service_ok")
        probe_summaries = {
            q: summarize_observations(obs, q, "dns_ok") for q in scenario.probe_names
        }
        paths[spec.id] = {
            "spec": {
                "id": spec.id,
                "label": spec.label,
                "region": spec.region,
                "network": spec.network,
                "device": spec.device,
                "app": spec.app,
                "interval": spec.interval,
                "phase": spec.phase,
                "layers": [p for p in spec.layers],
            },
            "observations": obs,
            "dns": target_summary,
            "service": service_summary,
            "probes": probe_summaries,
            "background_event_count": len(run.background_events),
        }
    worst = None
    for pid, p in paths.items():
        s = p["dns"]
        rec = s["recovery"]
        if s["affected"]:
            rank = rec if rec is not None else 10**12
            if worst is None or rank > worst[1]:
                worst = (pid, rank)
    return {
        "scenario": scenario.to_dict(),
        "paths": paths,
        "worst_path_id": worst[0] if worst else None,
        "path_count": len(paths),
    }
