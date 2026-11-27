"""Multi-level resolver chain, forwarders, iterative resolution, endpoints.

A resolver is an ordered chain of caching stages (outermost first).  The
outermost stage is what the client talks to; a miss cascades inward, and the
innermost stage either forwards to another resolver or iterates from the root.
Two-stage resolvers model a Windows DNS server in front of a dnsmasq
forwarder; one-stage resolvers are ordinary recursive resolvers.

Packets crossing between *boxes* are encoded to wire bytes and decoded again.

Stale-while-revalidate is modelled honestly: serving a stale answer schedules a
background refresh at ``now + refresh_latency`` as a discrete event; the refresh
queries the authority with the zone data as of that exact moment and stores the
result.  Until it completes, later queries keep getting the stale answer.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from . import wire
from .authority import Authority, AuthResult
from .cache import Cache, CachePolicy, build_response_from_entry
from .wire import Message, Question, RR, TYPE_A, TYPE_NS, TYPE_SOA


def roundtrip(msg: Message) -> Tuple[Message, int]:
    data = wire.encode(msg)
    return wire.decode(data), len(data)


# ---------------------------------------------------------------------------
# Root: a synthetic root/TLD layer that delegates lab zones to authorities
# ---------------------------------------------------------------------------


class RootZone:
    def __init__(self, world):
        self.world = world
        self.queries = 0

    def delegation_for(self, qname: str) -> Optional[Tuple[str, Authority]]:
        best_apex = ""
        best_auth = None
        for apex in self.world.zones:
            if wire.is_subdomain(qname, apex) and len(apex) > len(best_apex):
                auth = self.world.authority_for(apex)
                if auth:
                    best_apex, best_auth = apex, auth
        if best_auth is None:
            return None
        return best_apex, best_auth

    def handle_query(self, msg: Message, now: float) -> AuthResult:
        self.queries += 1
        if not msg.questions:
            m = Message(id=msg.id, flags=wire.FLAG_QR)
            m.set_rcode(wire.RCODE_FORMERR)
            return AuthResult(kind="servfail", message=m)
        q = msg.questions[0]
        qname = wire.normalize_name(q.name)
        d = self.delegation_for(qname)
        if d is None:
            m = Message(id=msg.id, flags=wire.FLAG_QR, questions=list(msg.questions))
            m.authority = [RR("", TYPE_SOA, wire.CLASS_IN, 86400,
                              ("ns.root", "hostmaster.root", 1, 3600, 600, 86400, 300))]
            m.set_rcode(wire.RCODE_NXDOMAIN)
            return AuthResult(kind="answer", message=m, zone_apex="")
        apex, auth = d
        zone = self.world.zones[apex]
        m = Message(id=msg.id, flags=wire.FLAG_QR, questions=list(msg.questions))
        m.authority = [RR(apex, TYPE_NS, wire.CLASS_IN, 3600, ns) for ns in zone.nameservers]
        m.additional = [RR(ns, TYPE_A, wire.CLASS_IN, 3600, auth.ip) for ns in zone.nameservers]
        m.set_rcode(wire.RCODE_NOERROR)
        return AuthResult(kind="referral", message=m, zone_apex=apex,
                          referral_zone=apex, referral_ns=list(zone.nameservers))


# ---------------------------------------------------------------------------
# Network: carries packets between boxes
# ---------------------------------------------------------------------------


@dataclass
class Resolved:
    message: Message
    level: str = ""
    source: str = ""          # authority | cache | stale | upstream
    hops: int = 0
    queried_authority: bool = False


def servfail_message(req: Message) -> Message:
    m = Message(id=req.id, flags=wire.FLAG_QR | wire.FLAG_RA, questions=list(req.questions))
    m.set_rcode(wire.RCODE_SERVFAIL)
    return m


class Network:
    def __init__(self, world):
        self.world = world
        self.root = RootZone(world)
        self.authority_queries = 0
        self.resolvers: Dict[str, "ResolverRuntime"] = {}

    def ask_authority(self, auth: Authority, qname: str, qtype: int, now: float) -> Message:
        msg = wire.make_query(qname, qtype, want_recursion=False)
        packet, _ = roundtrip(msg)
        resp = auth.handle_query(packet, now)
        self.authority_queries += 1
        out, _ = roundtrip(resp.message)
        return out

    def iterative_lookup(self, qname: str, qtype: int, now: float,
                         trace: Optional[List[dict]] = None) -> Resolved:
        req = wire.make_query(qname, qtype, want_recursion=False)
        req, qsize = roundtrip(req)
        if trace is not None:
            trace.append({"box": "递归器→根", "dir": "out", "qname": qname,
                          "qtype": wire.TYPE_NAMES.get(qtype, str(qtype)),
                          "bytes": qsize, "packet": req.to_dict()})
        current: Optional[Authority] = None
        msg = req
        hops = 0
        label = "根/TLD"
        while hops < 12:
            hops += 1
            if current is None:
                res = self.root.handle_query(msg, now)
                self.authority_queries += 1
            else:
                res = current.handle_query(msg, now)
                self.authority_queries += 1
            reply, rsize = roundtrip(res.message)
            if trace is not None:
                trace.append({"box": label, "dir": "in",
                              "rcode": wire.RCODE_NAMES.get(reply.rcode, str(reply.rcode)),
                              "aa": reply.aa, "bytes": rsize, "packet": reply.to_dict()})
            if res.kind == "referral":
                auth = None
                for rr in reply.authority:
                    if rr.rtype == TYPE_NS:
                        auth = self.world.authority_for(rr.rdata)
                        if auth:
                            break
                if auth is None:
                    return Resolved(servfail_message(req), "权威服务器", "authority", hops, True)
                current = auth
                label = auth.server_id
                msg = wire.make_query(qname, qtype, want_recursion=False)
                msg, _ = roundtrip(msg)
                continue
            if reply.rcode in (wire.RCODE_SERVFAIL, wire.RCODE_REFUSED):
                return Resolved(reply, label, "authority", hops, True)
            return Resolved(reply, label, "authority", hops, True)
        return Resolved(servfail_message(req), "权威服务器", "authority", hops, True)


# ---------------------------------------------------------------------------
# One resolver = a chain of caching stages
# ---------------------------------------------------------------------------


class ResolverRuntime:
    def __init__(self, key: str, profile, network: Network, scheduler: Callable):
        self.key = key
        self.profile = profile
        self.network = network
        self.scheduler = scheduler
        self.stages: List[Tuple[str, Cache]] = []
        for stage_label, policy_key in profile.stages:
            policy = network.world.policies[policy_key]
            self.stages.append((stage_label, Cache(policy)))

    @property
    def label(self) -> str:
        return self.profile.name

    # -- entry point -------------------------------------------------------
    def query(self, qname: str, qtype: int, now: float,
              trace: Optional[List[dict]] = None) -> Resolved:
        return self._from_stage(0, qname, qtype, now, trace)

    # -- internals ---------------------------------------------------------
    def _from_stage(self, idx: int, qname: str, qtype: int, now: float,
                    trace: Optional[List[dict]]) -> Resolved:
        label, cache = self.stages[idx]
        qname = wire.normalize_name(qname)

        entry = cache.entries.get((qname, qtype))
        # NXDOMAIN is stored under (qname, 0) and answers any qtype; it is
        # checked separately below.
        if entry is None:
            nx = cache.entries.get((qname, 0))
            if nx is not None and nx.expires_at > now:
                entry = nx
        # aggressive NXDOMAIN inherited from an ancestor
        matched_anc = None
        if entry is None and cache.policy.aggressive_neg:
            for anc in wire.ancestors(qname)[1:]:
                e = cache.entries.get((anc, 0))
                if e is not None and e.negative and e.rcode == wire.RCODE_NXDOMAIN \
                        and e.expires_at > now:
                    entry, matched_anc = e, anc
                    break

        if entry is not None:
            if now < entry.expires_at:
                if trace is not None:
                    trace.append({"box": label, "dir": "cache-hit", "qname": qname,
                                  "expires_at": round(entry.expires_at, 1),
                                  "ttl_left": entry.remaining(now), "bytes": 0})
                resp = build_response_from_entry(Question(qname, qtype), entry, now, cache.policy)
                if matched_anc and wire.normalize_name(matched_anc) != qname:
                    resp.set_rcode(wire.RCODE_NXDOMAIN)
                return Resolved(resp, label, "cache", 0)
            # expired: may serve stale while a background refresh runs
            if self._can_serve_stale(cache, entry, now):
                self._schedule_refresh(idx, qname, qtype, now, entry, cache)
                if trace is not None:
                    trace.append({"box": label, "dir": "stale", "qname": qname,
                                  "expired_at": round(entry.expires_at, 1), "bytes": 0})
                resp = build_response_from_entry(Question(qname, qtype), entry, now,
                                                 cache.policy, stale=True)
                if matched_anc and wire.normalize_name(matched_anc) != qname:
                    resp.set_rcode(wire.RCODE_NXDOMAIN)
                return Resolved(resp, label, "stale", 0)
            cache.entries.pop((qname, qtype), None)
            cache.entries.pop((qname, 0), None)

        # miss -> go inward
        down = self._inward(idx, qname, qtype, now, trace)
        stored = cache.store(now, qname, qtype, down.message)
        if trace is not None:
            trace.append({"box": label, "dir": "miss-store", "qname": qname,
                          "rcode": wire.RCODE_NAMES.get(down.message.rcode, "?"),
                          "stored_ttl": stored.ttl_effective if stored else None, "bytes": 0})
        resp = down.message
        # A cache must hand out an answer with its own TTL accounting; the
        # downstream already decremented, that is fine.
        return Resolved(resp, label, down.source, down.hops, down.queried_authority)

    def _can_serve_stale(self, cache: Cache, entry, now: float) -> bool:
        p = cache.policy
        if not p.serve_stale:
            return False
        if entry.negative:
            # RFC 8767 only covers positive answers; a few boxes also serve
            # stale negatives.  This lab treats stale negatives as off.
            return False
        return now <= entry.expires_at + p.max_stale

    def _schedule_refresh(self, idx: int, qname: str, qtype: int, now: float,
                          entry, cache: Cache) -> None:
        due = now + cache.policy.refresh_latency
        if entry.refresh_scheduled and getattr(entry, "refresh_due", 1e18) <= due:
            return
        entry.refresh_scheduled = True
        entry.refresh_due = due

        def refresh():
            down = self._inward(idx, qname, qtype, due, None)
            fresh = cache.store(due, qname, qtype, down.message)
            if fresh is not None:
                fresh.refreshed_at = due

        self.scheduler(due, refresh)

    def _inward(self, idx: int, qname: str, qtype: int, now: float,
                trace: Optional[List[dict]]) -> Resolved:
        if idx + 1 < len(self.stages):
            return self._from_stage(idx + 1, qname, qtype, now, trace)
        if self.profile.upstream:
            up = self.network.resolvers[self.profile.upstream]
            r = up.query(qname, qtype, now, trace)
            return Resolved(r.message, r.level, "upstream", r.hops, r.queried_authority)
        return self.network.iterative_lookup(qname, qtype, now, trace)

    # -- introspection -----------------------------------------------------
    def snapshot(self, now: float, name: Optional[str] = None) -> List[dict]:
        out = []
        for stage_label, cache in self.stages:
            out.append({
                "resolver": self.key,
                "resolver_name": self.label,
                "stage": stage_label,
                "policy": policy_dict(cache.policy),
                "entries": cache.snapshot(now, name),
            })
        return out


def policy_dict(p: CachePolicy) -> dict:
    return {
        "pos_min": p.pos_min, "pos_max": p.pos_max, "pos_fixed": p.pos_fixed,
        "neg_min": p.neg_min, "neg_max": p.neg_max, "neg_fixed": p.neg_fixed,
        "cache_without_soa": p.cache_without_soa,
        "aggressive_neg": p.aggressive_neg,
        "serve_stale": p.serve_stale, "max_stale": p.max_stale,
        "refresh_latency": p.refresh_latency,
    }


# ---------------------------------------------------------------------------
# Endpoint: app cache -> OS cache -> resolver chain
# ---------------------------------------------------------------------------


class EndpointRuntime:
    def __init__(self, path_key: str, endpoint_profile, resolver: ResolverRuntime,
                 scheduler: Callable):
        self.path_key = path_key
        self.profile = endpoint_profile
        self.resolver = resolver
        self.scheduler = scheduler
        # Application layer sits above the OS stub: the app asks its own cache
        # first, then the OS, mirroring how apps use their own HTTP/DNS caches.
        self.app_cache = Cache(endpoint_profile.app_policy)
        self.os_cache = Cache(endpoint_profile.os_policy)

    def query(self, qname: str, qtype: int, now: float,
              trace: Optional[List[dict]] = None) -> Resolved:
        qname = wire.normalize_name(qname)
        for layer, cache in (("应用缓存", self.app_cache), ("系统缓存", self.os_cache)):
            r = self._lookup(layer, cache, qname, qtype, now, trace)
            if r is not None:
                return r
        res = self.resolver.query(qname, qtype, now, trace)
        self.os_cache.store(now, qname, qtype, res.message)
        self.app_cache.store(now, qname, qtype, res.message)
        return res

    def _lookup(self, layer: str, cache: Cache, qname: str, qtype: int, now: float,
                trace: Optional[List[dict]]) -> Optional[Resolved]:
        label = f"{self.profile.name}/{layer}"
        entry = cache.entries.get((qname, qtype))
        if entry is None:
            entry = cache.entries.get((qname, 0))
            if entry is not None and entry.expires_at <= now:
                entry = None
        if entry is None and cache.policy.aggressive_neg:
            for anc in wire.ancestors(qname)[1:]:
                e = cache.entries.get((anc, 0))
                if e is not None and e.negative and e.rcode == wire.RCODE_NXDOMAIN \
                        and e.expires_at > now:
                    entry = e
                    if trace is not None:
                        trace.append({"box": label, "dir": "cache-hit-subtree",
                                      "qname": qname, "matched": anc, "bytes": 0})
                    return Resolved(build_response_from_entry(
                        Question(qname, qtype), e, now, cache.policy), label, "cache", 0)
        if entry is None:
            return None
        if now < entry.expires_at:
            if trace is not None:
                trace.append({"box": label, "dir": "cache-hit", "qname": qname,
                              "expires_at": round(entry.expires_at, 1),
                              "ttl_left": entry.remaining(now), "bytes": 0})
            return Resolved(build_response_from_entry(
                Question(qname, qtype), entry, now, cache.policy), label, "cache", 0)
        p = cache.policy
        if p.serve_stale and not entry.negative and now <= entry.expires_at + p.max_stale:
            due = now + p.refresh_latency
            if not entry.refresh_scheduled or getattr(entry, "refresh_due", 1e18) > due:
                entry.refresh_scheduled = True
                entry.refresh_due = due

                def refresh():
                    r = self.resolver.query(qname, qtype, due)
                    cache.store(due, qname, qtype, r.message)

                self.scheduler(due, refresh)
            if trace is not None:
                trace.append({"box": label, "dir": "stale", "qname": qname,
                              "expired_at": round(entry.expires_at, 1), "bytes": 0})
            return Resolved(build_response_from_entry(
                Question(qname, qtype), entry, now, cache.policy, stale=True),
                label, "stale", 0)
        cache.entries.pop((qname, qtype), None)
        cache.entries.pop((qname, 0), None)
        return None

    def snapshot(self, now: float, name: Optional[str] = None) -> dict:
        return {
            "path": self.path_key,
            "endpoint": self.profile.name,
            "app": {"name": "应用内缓存",
                    "policy": policy_dict(self.profile.app_policy),
                    "entries": self.app_cache.snapshot(now, name)},
            "os": {"name": "系统 DNS 缓存",
                   "policy": policy_dict(self.profile.os_policy),
                   "entries": self.os_cache.snapshot(now, name)},
        }
