"""Cache model with realistic TTL handling.

Implements the behaviours that decide how long a deleted-then-recreated name
stays broken:

* RFC 2308 negative caching: the negative TTL comes from the SOA (MINIMUM vs
  SOA TTL) carried in the authority section.
* per-level clamps (``neg_min``/``neg_max``) and fixed overrides used by some
  ISP resolvers, CPEs and mobile OS caches.
* "aggressive" propagation of an NXDOMAIN answer to the whole subtree.
* stale-while-revalidate: an expired positive answer is served while a
  background refresh runs; the refreshed answer (possibly NXDOMAIN) is what
  later queries see.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import wire
from .wire import RR, TYPE_SOA, RCODE_NOERROR, RCODE_NXDOMAIN, CLASS_IN


@dataclass
class CachePolicy:
    name: str
    # positive answers
    pos_min: int = 0
    pos_max: int = 86400
    pos_fixed: Optional[int] = None       # ignore DNS TTL, use this
    # negative answers (NXDOMAIN / NODATA)
    neg_min: int = 0
    neg_max: int = 3600
    neg_fixed: Optional[int] = None       # ignore zone SOA, use this
    cache_without_soa: bool = False
    # aggressive? treat an NXDOMAIN as covering all subdomains
    aggressive_neg: bool = False
    # stale-while-revalidate (positive answers only)
    serve_stale: bool = False
    max_stale: int = 0
    refresh_latency: float = 0.0
    stale_answer_ttl: int = 30

    def clamp_positive(self, ttl: int) -> Optional[int]:
        if self.pos_fixed is not None:
            return int(self.pos_fixed)
        ttl = int(ttl)
        if ttl < self.pos_min:
            ttl = self.pos_min
        if ttl > self.pos_max:
            ttl = self.pos_max
        return ttl

    def effective_negative_ttl(self, soa_ttl: Optional[int], soa_minimum: Optional[int]) -> Optional[int]:
        if self.neg_fixed is not None:
            return int(self.neg_fixed)
        if soa_ttl is None or soa_minimum is None:
            return 60 if self.cache_without_soa else None
        base = min(int(soa_ttl), int(soa_minimum))
        base = max(base, self.neg_min)
        base = min(base, self.neg_max)
        return base


@dataclass
class CacheEntry:
    qname: str
    qtype: int
    negative: bool
    rcode: int
    answers: List[RR]
    authority: List[RR]
    stored_at: float
    expires_at: float
    ttl_effective: int
    # For NXDOMAIN, subtree coverage is a policy decision applied at lookup.
    stale: bool = False
    refresh_scheduled: bool = False
    refreshed_at: Optional[float] = None

    def remaining(self, now: float) -> int:
        return max(0, int(round(self.expires_at - now)))

    def describe(self, now: float) -> dict:
        return {
            "qname": self.qname,
            "type": wire.TYPE_NAMES.get(self.qtype, str(self.qtype)),
            "negative": self.negative,
            "rcode": wire.RCODE_NAMES.get(self.rcode, str(self.rcode)),
            "stored_at": round(self.stored_at, 1),
            "expires_at": round(self.expires_at, 1),
            "ttl_left": self.remaining(now),
            "ttl_effective": self.ttl_effective,
            "answers": [rr.to_dict() for rr in self.answers],
            "authority": [rr.to_dict() for rr in self.authority],
        }


@dataclass
class CacheHit:
    entry: CacheEntry
    stale: bool = False
    matched_name: Optional[str] = None  # ancestor name for aggressive NXDOMAIN


class Cache:
    """A DNS cache with one policy.  Time is always passed in explicitly."""

    def __init__(self, policy: CachePolicy, label: str = ""):
        self.policy = policy
        self.label = label or policy.name
        # (qname, qtype) -> entry ; qtype 0 is used for NXDOMAIN entries
        self.entries: Dict[Tuple[str, int], CacheEntry] = {}
        self.flushes: List[float] = []

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _soa_from(authority: List[RR]) -> Optional[RR]:
        for rr in authority:
            if rr.rtype == TYPE_SOA:
                return rr
        return None

    def _negative_ttl(self, authority: List[RR]) -> Optional[int]:
        soa = self._soa_from(authority)
        if soa is None:
            return self.policy.effective_negative_ttl(None, None)
        mname, rname, serial, refresh, retry, expire, minimum = soa.rdata
        return self.policy.effective_negative_ttl(soa.ttl, minimum)

    def _positive_ttl(self, answers: List[RR]) -> Optional[int]:
        if not answers:
            return None
        return self.policy.clamp_positive(min(rr.ttl for rr in answers))

    # -- store -------------------------------------------------------------
    def store(self, now: float, qname: str, qtype: int, response: "wire.Message") -> Optional[CacheEntry]:
        qname = wire.normalize_name(qname)
        rcode = response.rcode
        if rcode in (wire.RCODE_SERVFAIL, wire.RCODE_REFUSED, wire.RCODE_FORMERR):
            return None
        if rcode == RCODE_NXDOMAIN:
            ttl = self._negative_ttl(response.authority)
            if ttl is None:
                return None
            # Name error: the name does not exist at all, so any positive
            # entries we held for this name (and any NODATA entries) are now
            # known to be wrong and must be discarded.  This is what makes a
            # stale-while-revalidate refresh actually end the stale window.
            for key in list(self.entries):
                if key[0] == qname:
                    self.entries.pop(key, None)
            key = (qname, 0)
            entry = CacheEntry(qname, 0, True, rcode, [], list(response.authority),
                               now, now + ttl, ttl)
            self.entries[key] = entry
            return entry
        # NOERROR
        answers = list(response.answers)
        has_answer = any(rr.rtype == qtype for rr in answers) or (
            qtype == wire.TYPE_ANY and bool(answers)
        )
        if not has_answer:
            # NODATA: cached against <name,type>; a positive entry for the same
            # tuple is obsolete.
            ttl = self._negative_ttl(response.authority)
            if ttl is None:
                return None
            self.entries.pop((qname, qtype), None)
            key = (qname, qtype)
            entry = CacheEntry(qname, qtype, True, RCODE_NOERROR, [], list(response.authority),
                               now, now + ttl, ttl)
            self.entries[key] = entry
            return entry
        ttl = self._positive_ttl(answers)
        if ttl is None:
            return None
        # A fresh positive answer supersedes any negative state for the name.
        self.entries.pop((qname, 0), None)
        key = (qname, qtype)
        entry = CacheEntry(qname, qtype, False, RCODE_NOERROR, answers,
                           list(response.authority), now, now + ttl, ttl)
        self.entries[key] = entry
        return entry

    # -- lookup ------------------------------------------------------------
    def lookup(self, now: float, qname: str, qtype: int) -> Optional[CacheHit]:
        qname = wire.normalize_name(qname)
        hit = self._lookup_exact(now, qname, qtype)
        if hit:
            return hit
        if self.policy.aggressive_neg:
            # An NXDOMAIN for an ancestor covers descendants (RFC 8198 style,
            # approximated the way "deny" CPE resolvers do it without DNSSEC).
            for anc in wire.ancestors(qname)[1:]:
                e = self.entries.get((anc, 0))
                if e and e.negative and e.rcode == RCODE_NXDOMAIN:
                    if now <= e.expires_at:
                        return CacheHit(e, matched_name=anc)
                    if self.policy.serve_stale and now <= e.expires_at + self.policy.max_stale:
                        return CacheHit(e, stale=True, matched_name=anc)
                    self.entries.pop((anc, 0), None)
        return None

    def _lookup_exact(self, now: float, qname: str, qtype: int) -> Optional[CacheHit]:
        for key in ((qname, qtype), (qname, 0)):
            e = self.entries.get(key)
            if not e:
                continue
            # NXDOMAIN entries answer any qtype; NODATA only the exact type.
            if key[1] == 0 and qtype != 0 and e.rcode != RCODE_NXDOMAIN:
                continue
            if now < e.expires_at:
                return CacheHit(e)
            if (not e.negative and self.policy.serve_stale
                    and now <= e.expires_at + self.policy.max_stale):
                return CacheHit(e, stale=True)
            self.entries.pop(key, None)
        return None

    def flush(self, now: float) -> int:
        n = len(self.entries)
        self.entries.clear()
        self.flushes.append(now)
        return n

    def snapshot(self, now: float, name_filter: Optional[str] = None) -> List[dict]:
        out = []
        for e in sorted(self.entries.values(), key=lambda x: x.expires_at):
            if name_filter and not wire.is_subdomain(name_filter, e.qname):
                if name_filter not in wire.ancestors(e.qname):
                    continue
            d = e.describe(now)
            d["stale_available"] = bool(
                self.policy.serve_stale and not e.negative
                and now > e.expires_at and now <= e.expires_at + self.policy.max_stale
            )
            out.append(d)
        return out


def build_response_from_entry(question: wire.Question, entry: CacheEntry, now: float,
                              policy: CachePolicy, stale: bool = False) -> "wire.Message":
    ttl_remaining = entry.remaining(now)
    flags = wire.FLAG_QR | wire.FLAG_RA
    if stale:
        ttl_remaining = policy.stale_answer_ttl
    msg = wire.Message(
        id=0,
        flags=flags,
        questions=[question],
        answers=[rr.copy_with_ttl(ttl_remaining) for rr in entry.answers],
        authority=[rr.copy_with_ttl(ttl_remaining) for rr in entry.authority],
    )
    msg.set_rcode(entry.rcode)
    return msg
