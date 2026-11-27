"""Discrete-event simulation engine.

Time starts negative during a warm-up window (default 15 minutes) in which all
user paths query normally, so every layer holds a realistic positive entry when
the first change op fires at t=0.  From then on the clock is driven by a single
event heap: record changes, periodic user queries and background refreshes
(stale-while-revalidate) all sit in the same queue, which guarantees that a
background refresh sees the zone data as it was at its own fire time.

Each user path is polled from its own endpoint profile (OS cache + app cache).
Each observation is classified against the authoritative truth at the same
instant:

    OK     positive answer matching the current zone data
    STALE  positive answer that is outdated (old IP / old CNAME target)
    FAIL   NXDOMAIN / NODATA / SERVFAIL — the user cannot resolve the name
"""
from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from . import wire
from .resolver import EndpointRuntime, Network, ResolverRuntime, roundtrip
from .world import Scenario, World
from .zone import ChangeOp, apply_change

STATE_OK = "OK"
STATE_STALE = "STALE"
STATE_FAIL = "FAIL"

CADENCE = {"win": 40.0, "mac": 45.0, "linux": 60.0, "android": 50.0,
           "ios": 50.0, "iot": 90.0}
WARMUP = 900.0

_BASE: Optional[World] = None


class SimError(RuntimeError):
    pass


def base_world() -> World:
    global _BASE
    if _BASE is None:
        from .world import build_lab, generate_scenarios
        _BASE = build_lab()
        _BASE.scenarios = {s.key: s for s in generate_scenarios(_BASE)}
    return _BASE


def scenarios() -> Dict[str, Scenario]:
    return base_world().scenarios


def qtype_of(name: str) -> int:
    return wire.NAME_TO_TYPE.get((name or "A").upper(), wire.TYPE_A)


def _zone_exists(zone, name: str) -> bool:
    name = wire.normalize_name(name)
    if name in zone.records:
        return True
    prefix = name + "."
    return any(o.startswith(prefix) for o in zone.records)


# ---------------------------------------------------------------------------


@dataclass
class Observation:
    t: float
    state: str
    rcode: str
    rdata: str
    source: str
    level: str
    expires_at: Optional[float] = None

    def as_dict(self) -> dict:
        return {"t": round(self.t, 1), "state": self.state, "rcode": self.rcode,
                "rdata": self.rdata, "source": self.source, "level": self.level,
                }


@dataclass
class PathResult:
    path: str
    label: str
    endpoint: str
    resolver: str
    observations: List[Observation] = field(default_factory=list)

    def first_fail(self, after: float = -1e9) -> Optional[float]:
        for o in self.observations:
            if o.t >= after and o.state == STATE_FAIL:
                return o.t
        return None

    def recovery_after(self, t: float) -> Optional[float]:
        seen = False
        for o in self.observations:
            if o.t < t:
                continue
            if o.state == STATE_FAIL:
                seen = True
            elif seen and o.state == STATE_OK:
                return o.t
        return None

    def last_state(self, upto: float) -> Optional[Observation]:
        last = None
        for o in self.observations:
            if o.t <= upto:
                last = o
            else:
                break
        return last

    def timeline(self) -> List[dict]:
        return [o.as_dict() for o in self.observations]

    def stale_windows(self) -> List[Tuple[float, float]]:
        out, start = [], None
        for o in self.observations:
            if o.state == STATE_STALE and start is None:
                start = o.t
            elif o.state != STATE_STALE and start is not None:
                out.append((start, o.t))
                start = None
        if start is not None:
            out.append((start, self.observations[-1].t))
        return out


class Simulation:
    def __init__(self, scenario: Scenario, world: Optional[World] = None,
                 warmup: float = WARMUP, horizon: Optional[float] = None):
        self.scenario = scenario
        self.world = (world or base_world()).clone()
        self.warmup = warmup
        self.horizon = default_horizon(scenario, self.world) if horizon is None else horizon
        self.network = Network(self.world)
        self.heap: List[Tuple[float, int, Callable]] = []
        self._seq = 0
        self.now = -warmup
        self.change_log: List[dict] = []
        self.flushes: List[dict] = []
        self.results: Dict[str, PathResult] = {}
        self.endpoints: Dict[str, EndpointRuntime] = {}
        self._truth: Dict[float, Tuple[str, str]] = {}

        for key, profile in self.world.resolvers.items():
            self.network.resolvers[key] = ResolverRuntime(key, profile, self.network, self._schedule)
        for path_key, path in self.world.paths.items():
            ep = self.world.endpoints[path.endpoint_key]
            rt = EndpointRuntime(path_key, ep,
                                 self.network.resolvers[path.resolver_key], self._schedule)
            self.endpoints[path_key] = rt
            self.results[path_key] = PathResult(
                path_key, path.name, ep.name, self.world.resolvers[path.resolver_key].name)
        self._prime()

    # -- event plumbing -----------------------------------------------------
    def _schedule(self, at: float, fn: Callable) -> None:
        self._seq += 1
        heapq.heappush(self.heap, (float(at), self._seq, fn))

    def _prime(self) -> None:
        for op in self.scenario.ops:
            self._schedule(float(op.at), lambda op=op: self._apply(op))
        for i, path in enumerate(self.world.paths.values()):
            # each endpoint has its own cadence and phase: different users look
            # at different times, which is why failure onset is staggered.
            cadence = CADENCE.get(path.endpoint_key, 60.0)
            t = -self.warmup + (i * 2.37) % cadence
            while t <= self.horizon:
                self._schedule(t, lambda p=path.key: self._query(p))
                t += cadence

    def _apply(self, op: ChangeOp) -> None:
        z = self.world.zone(op.zone)
        apply_change(z, op)
        self.change_log.append({
            "t": round(self.now, 1), "op": op.describe(), "serial": z.soa.serial,
            "negative_ttl": z.soa.negative_ttl, "default_ttl": z.default_ttl,
            "kind": op.kind, "name": op.name, "rtype": op.rtype,
        })
        # Anything edited at or below the name is now answerable with fresh
        # data; caches still hold old answers, which is the scenario's subject.

    def _query(self, path_key: str) -> None:
        rt = self.endpoints[path_key]
        try:
            res = rt.query(self.scenario.qname, qtype_of(self.scenario.qtype), self.now)
        except Exception as exc:  # a broken path should not kill the whole run
            self.results[path_key].observations.append(
                Observation(self.now, STATE_FAIL, "SIMERR", str(exc), "error", "error"))
            return
        truth = self.truth()
        self._record(path_key, res, truth)

    def _record(self, path_key, res, truth) -> None:
        msg = res.message
        state, rdata = classify(msg, self.scenario.qtype, truth)
        obs = Observation(round(self.now, 2), state,
                          wire.RCODE_NAMES.get(msg.rcode, str(msg.rcode)),
                          rdata, res.source, res.level)
        self.results[path_key].observations.append(obs)

    # -- truth --------------------------------------------------------------
    def truth(self) -> Tuple[str, str]:
        key = round(self.now, 3)
        if key in self._truth:
            return self._truth[key]
        sc = self.scenario
        auth = self.world.authority_for(sc.qname)
        if auth is None:
            out = ("nxdomain", "")
            self._truth[key] = out
            return out
        m = auth.handle_query(wire.make_query(sc.qname, qtype_of(sc.qtype), False), self.now).message
        qt = qtype_of(sc.qtype)
        if m.rcode == wire.RCODE_NXDOMAIN:
            out = ("nxdomain", "")
        else:
            vals = [rr.rdata for rr in m.answers if rr.rtype == qt]
            out = ("positive", "|".join(sorted(vals))) if vals else ("nodata", "")
        self._truth[key] = out
        return out

    # -- running ------------------------------------------------------------
    def run(self, until: Optional[float] = None) -> "Simulation":
        self._run_to(self.horizon if until is None else until)
        return self

    def _run_to(self, target: float) -> None:
        while self.heap and self.heap[0][0] <= target:
            at, _, fn = heapq.heappop(self.heap)
            self.now = max(at, self.now)
            fn()
        if target > self.now:
            self.now = target

    # -- reporting ----------------------------------------------------------
    def summary(self) -> dict:
        paths = {}
        first_fail = None
        last_rec = None
        worst = ""
        fail_counts = {}
        for key, pr in self.results.items():
            ff = pr.first_fail()
            rec = pr.recovery_after(ff) if ff is not None else None
            paths[key] = {
                "path": key, "label": pr.label, "endpoint": pr.endpoint,
                "resolver": pr.resolver,
                "fail_start": round(ff, 1) if ff is not None else None,
                "recovery": round(rec, 1) if rec is not None else None,
                "recovery_gap": round(rec - ff, 1) if rec is not None and ff is not None else None,
                "stale_windows": [(round(a, 1), round(b, 1)) for a, b in pr.stale_windows()],
                "timeline": pr.timeline(),
            }
            if ff is not None:
                first_fail = ff if first_fail is None else min(first_fail, ff)
                fail_counts[key] = sum(1 for o in pr.observations if o.state == STATE_FAIL)
            if rec is not None and (last_rec is None or rec > last_rec):
                last_rec, worst = rec, key
        return {
            "scenario": self.scenario.key,
            "title": self.scenario.title,
            "category": self.scenario.category,
            "zone": self.scenario.zone,
            "qname": self.scenario.qname,
            "first_fail": round(first_fail, 1) if first_fail is not None else None,
            "last_recovery": round(last_rec, 1) if last_rec is not None else None,
            "worst_path": worst,
            "failed_paths": len(fail_counts),
            "total_paths": len(self.results),
            "changes": self.change_log,
            "flushes": self.flushes,
            "horizon": self.horizon,
            "paths": paths,
        }

    def snapshot(self, at: float, path_keys: Optional[Sequence[str]] = None,
                 name: Optional[str] = None) -> dict:
        self._run_to(at)
        sc = self.scenario
        z = self.world.zone(sc.zone)
        out = {
            "t": round(self.now, 1),
            "authority": {
                "zone": sc.zone, "serial": z.soa.serial,
                "negative_ttl": z.soa.negative_ttl,
                "effective_neg": min(z.soa.ttl, z.soa.negative_ttl),
                "soa_ttl": z.soa.ttl,
                "default_ttl": z.default_ttl,
                "record_exists": _zone_exists(z, sc.qname),
                "rrsets": {wire.TYPE_NAMES.get(t, str(t)): v
                           for t, v in z.rrsets(sc.qname).items()},
            },
            "paths": {},
        }
        for key in (path_keys or list(self.endpoints.keys())):
            out["paths"][key] = self.endpoints[key].snapshot(self.now, name or sc.qname)
        return out

    def flush(self, levels: Sequence[str]) -> None:
        for key, rt in self.endpoints.items():
            if "app" in levels or f"app:{key}" in levels:
                n = rt.app_cache.flush(self.now)
                self.flushes.append({"t": round(self.now, 1),
                                     "level": f"应用缓存[{key}]", "entries": n})
            if "os" in levels or f"os:{key}" in levels:
                n = rt.os_cache.flush(self.now)
                self.flushes.append({"t": round(self.now, 1),
                                     "level": f"系统缓存[{key}]", "entries": n})
        for rkey, rr in self.network.resolvers.items():
            if rkey in levels or "all-resolvers" in levels:
                for stage, cache in rr.stages:
                    n = cache.flush(self.now)
                    self.flushes.append({"t": round(self.now, 1), "level": stage, "entries": n})

    def query_at(self, at: float, path_key: str, trace: bool = True) -> dict:
        self._run_to(at)
        trace_list: List[dict] = []
        res = self.endpoints[path_key].query(self.scenario.qname,
                                             qtype_of(self.scenario.qtype), self.now,
                                             trace=trace_list if trace else None)
        state, rdata = classify(res.message, self.scenario.qtype, self.truth())
        return {
            "t": round(self.now, 1), "path": path_key, "state": state,
            "rcode": wire.RCODE_NAMES.get(res.message.rcode, str(res.message.rcode)),
            "rdata": rdata, "level": res.level, "source": res.source,
            "trace": trace_list,
            "response": res.message.to_dict(),
        }


# ---------------------------------------------------------------------------


def classify(msg: wire.Message, qtype_s: str, truth: Tuple[str, str]) -> Tuple[str, str]:
    qt = qtype_of(qtype_s)
    if msg.rcode in (wire.RCODE_SERVFAIL, wire.RCODE_NXDOMAIN,
                     wire.RCODE_REFUSED, wire.RCODE_FORMERR):
        return STATE_FAIL, ""
    vals = [rr.rdata for rr in msg.answers if rr.rtype == qt]
    if not vals:
        return STATE_FAIL, ""       # NODATA / dangling CNAME
    val = "|".join(sorted(vals))
    kind, truth_val = truth
    if kind != "positive":
        return STATE_STALE, val
    return (STATE_OK if val == truth_val else STATE_STALE), val


def default_horizon(scenario: Scenario, world: World) -> float:
    last_op = max([op.at for op in scenario.ops] + [0.0])
    z = world.zone(scenario.zone)
    soa_ttl = z.soa.ttl
    bound = 1800
    candidates = [min(soa_ttl, z.soa.negative_ttl)]
    for op in scenario.ops:
        if op.kind == "set_negative_ttl" and op.value is not None:
            candidates.append(min(soa_ttl, int(op.value)))
    for p in list(world.policies.values()):
        for c in candidates:
            eff = p.effective_negative_ttl(soa_ttl, c)
            if eff:
                bound = max(bound, eff)
            bound = max(bound, p.pos_fixed or 0)
            bound = max(bound, p.max_stale if p.serve_stale else 0)
    for ep in world.endpoints.values():
        for p in (ep.app_policy, ep.os_policy):
            for c in candidates:
                eff = p.effective_negative_ttl(soa_ttl, c)
                if eff:
                    bound = max(bound, eff)
            bound = max(bound, p.pos_fixed or 0, p.pos_max)
            bound = max(bound, p.max_stale if p.serve_stale else 0)
    return min(last_op + bound + 600, 172800)
