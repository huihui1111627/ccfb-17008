"""Authoritative name servers.

Each authority holds one or more zones and answers queries by walking the
zone content: exact RRset, CNAME chain, NS delegation (referral), NODATA for an
existing name, NXDOMAIN for a missing name.  Negative answers carry the SOA in
the authority section with TTL = min(SOA TTL, SOA MINIMUM) per RFC 2308, so a
downstream cache has everything it needs to compute its own negative TTL.

Authorities are plugged into the simulator through `resolve()` which returns
either an authoritative answer or a referral; the recursive resolver in
`resolver.py` drives the whole tree.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import wire
from .wire import (Message, Question, RR, RR as RRclass, TYPE_A, TYPE_AAAA,
                   TYPE_CNAME, TYPE_NS, TYPE_SOA, TYPE_ANY, CLASS_IN,
                   RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_SERVFAIL)
from .zone import Zone, Soa


@dataclass
class AuthResult:
    """Outcome of asking one authoritative server."""
    kind: str            # "answer" | "referral" | "lame" | "servfail"
    message: Optional[Message] = None
    zone_apex: str = ""
    referral_ns: List[str] = field(default_factory=list)
    referral_zone: str = ""


class Authority:
    """One authoritative server process, holding one or more zones."""

    def __init__(self, server_id: str, zones: List[Zone], ip: str = "", flavor: str = "bind"):
        self.server_id = server_id
        self.zones: Dict[str, Zone] = {z.apex: z for z in zones}
        self.ip = ip
        self.flavor = flavor
        # Operational knobs that change what the wire answer looks like.
        self.soa_ttl_override: Optional[int] = None   # some panels let you set SOA TTL
        self.answer_rate: float = 1.0                 # 0..1 chance of answering vs SERVFAIL
        self.servfail_rcode: int = RCODE_SERVFAIL
        # counters
        self.queries: int = 0
        self.answers_served: int = 0
        self.negative_served: int = 0

    # -- zone selection ----------------------------------------------------
    def zone_for(self, qname: str) -> Optional[Zone]:
        best = None
        for apex, z in self.zones.items():
            if wire.is_subdomain(qname, apex):
                if best is None or len(apex) > len(best.apex):
                    best = z
        return best

    def serves_zone(self, apex: str) -> bool:
        return apex in self.zones

    # -- SOA / negative helper --------------------------------------------
    def _soa_rr(self, zone: Zone) -> RR:
        ttl = self.soa_ttl_override if self.soa_ttl_override is not None else zone.soa.ttl
        return zone.soa.to_rr(zone.apex, ttl)

    def _negative_ttl(self, zone: Zone) -> int:
        soa = self._soa_rr(zone)
        return min(soa.ttl, zone.soa.negative_ttl)

    # -- main query handling ----------------------------------------------
    def handle_query(self, msg: Message, now: float) -> AuthResult:
        """Process one query message and return a wire-level Message."""
        if not msg.questions:
            return AuthResult(kind="servfail", message=self._error(msg, wire.RCODE_FORMERR))
        q = msg.questions[0]
        qname = wire.normalize_name(q.name)
        # Operational failure injection: some authorities stop answering.
        if self.answer_rate < 1.0:
            # deterministic per-name hash so failure isn't random noise
            h = sum(ord(c) for c in qname) % 100
            if h >= int(self.answer_rate * 100):
                self.queries += 1
                return AuthResult(kind="servfail", message=self._error(msg, RCODE_SERVFAIL))
        self.queries += 1

        zone = self.zone_for(qname)
        if zone is None:
            return AuthResult(kind="lame", message=self._error(msg, wire.RCODE_REFUSED))

        answer = self._resolve_in_zone(zone, qname, q.qtype, msg)
        return AuthResult(kind="answer", message=answer, zone_apex=zone.apex)

    # -- in-zone resolution ----------------------------------------------
    def _resolve_in_zone(self, zone: Zone, qname: str, qtype: int, req: Message) -> Message:
        resp = Message(id=req.id, flags=wire.FLAG_QR | wire.FLAG_AA | wire.FLAG_RA,
                       questions=[Question(qname, qtype, CLASS_IN)])
        answers: List[RR] = []
        # Walk up from qname to the apex looking for the closest owner name.
        closest = None
        for anc in wire.ancestors(qname):
            if anc in zone.records:
                closest = anc
                break
        if closest is None:
            # name does not exist; check empty non-terminal
            if zone.existing_name(qname):
                closest = qname
            else:
                # NXDOMAIN
                resp.answers = []
                resp.authority = [self._soa_rr(zone)]
                resp.set_rcode(RCODE_NXDOMAIN)
                self.negative_served += 1
                return resp

        do_ttl: Optional[int] = None
        current = qname
        hops = 0
        # If qtype is NS and qname is the apex, answer with the zone's NS set.
        while hops < 8:
            hops += 1
            rrs = zone.records.get(current, {})
            if current != qname and not rrs:
                break
            if TYPE_CNAME in rrs and qtype not in (TYPE_CNAME, TYPE_ANY):
                cname_ttl = zone.ttl_for(current, TYPE_CNAME)
                for rd in rrs[TYPE_CNAME]:
                    answers.append(RR(current, TYPE_CNAME, CLASS_IN, cname_ttl, rd))
                    current = wire.normalize_name(rd)
                continue
            if qtype in rrs or qtype == TYPE_ANY:
                ttl = zone.ttl_for(current, qtype)
                if qtype == TYPE_ANY:
                    for t, rds in rrs.items():
                        for rd in rds:
                            answers.append(RR(current, t, CLASS_IN, zone.ttl_for(current, t), rd))
                else:
                    for rd in rrs[qtype]:
                        answers.append(RR(current, qtype, CLASS_IN, ttl, rd))
                resp.answers = answers
                # optional authority SOA for positive answers too (harmless)
                resp.authority = [self._soa_rr(zone)] if answers else []
                resp.set_rcode(RCODE_NOERROR)
                self.answers_served += 1
                return resp
            # delegation: NS at a name other than apex
            if TYPE_NS in rrs and current != zone.apex:
                resp.answers = answers
                resp.authority = [RR(current, TYPE_NS, CLASS_IN, zone.default_ttl, rd) for rd in rrs[TYPE_NS]]
                resp.set_rcode(RCODE_NOERROR)
                return resp
            # name exists but no such type -> NODATA
            break
        # NODATA (name exists, type does not) - or CNAME ended at missing name
        resp.answers = answers
        if answers and answers[-1].rtype == TYPE_CNAME and not any(rr.rtype == qtype for rr in answers):
            # CNAME points to a non-existent name in this zone -> NXDOMAIN at target
            resp.authority = [self._soa_rr(zone)]
            resp.set_rcode(RCODE_NXDOMAIN)
            self.negative_served += 1
            return resp
        resp.authority = [self._soa_rr(zone)]
        resp.set_rcode(RCODE_NOERROR)
        self.negative_served += 1
        return resp

    # -- helpers -----------------------------------------------------------
    def _error(self, req: Message, rcode: int) -> Message:
        m = Message(id=req.id, flags=wire.FLAG_QR | wire.FLAG_RA,
                    questions=list(req.questions))
        m.set_rcode(rcode)
        return m

    def zone_state(self, apex: str) -> dict:
        z = self.zones.get(apex)
        if not z:
            return {}
        return {
            "apex": z.apex,
            "serial": z.soa.serial,
            "negative_ttl": z.soa.negative_ttl,
            "default_ttl": z.default_ttl,
            "nameservers": list(z.nameservers),
            "record_count": sum(len(rds) for owner in z.records.values() for rds in owner.values()),
        }
