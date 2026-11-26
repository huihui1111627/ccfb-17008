"""Cache-bearing DNS nodes: applications, OS stubs, forwarders and recursors."""
from __future__ import annotations

from dataclasses import replace
from typing import Any, Dict, List, Optional, Tuple

from .cache import CacheEntry, CachePolicy
from .net import ResolveContext, WireBus
from .wire import (
    TYPE_A,
    TYPE_AAAA,
    TYPE_CNAME,
    TYPE_SOA,
    Message,
    RR,
    fqdn,
)


class CacheNode:
    def __init__(
        self,
        node_id: str,
        policy: CachePolicy,
        upstream: Optional[Any] = None,
        iterative: bool = False,
        root: Optional[Any] = None,
        address: Optional[str] = None,
    ) -> None:
        self.id = node_id
        self.policy = policy
        self.layer = policy.layer
        self.upstream = upstream
        self.iterative = iterative
        self.root = root
        self.address = address or f"10.100.{abs(hash(node_id)) % 250}.{abs(hash(node_id)) % 250}"
        self.entries: List[CacheEntry] = []
        self.purge_log: List[Dict[str, Any]] = []

    # ------------------------------------------------------------------ wire
    def handle_datagram(self, data: bytes, ctx: ResolveContext) -> Message:
        return self.handle_wire(Message.unpack(data), ctx)

    def handle_wire(self, message: Message, ctx: ResolveContext) -> Message:
        q = message.first_question()
        if q is None:
            resp = Message(qr=1, rcode=1)
            return message.clone_header_to(resp)
        result = self.resolve(q.name, q.qtype, ctx)
        result.msg_id = message.msg_id
        result.questions = list(message.questions)
        result.rd = message.rd
        result.ra = 1
        return result

    # ----------------------------------------------------------------- lookup
    def _matching(self, qname: str, qtype: int) -> List[CacheEntry]:
        return [e for e in self.entries if e.covers(qname, qtype)]

    def lookup(self, qname: str, qtype: int, now: int) -> Tuple[Optional[CacheEntry], str]:
        candidates = self._matching(qname, qtype)
        usable: List[Tuple[int, int, CacheEntry, str]] = []
        for entry in candidates:
            state = entry.state_at(now)
            if state == "fresh":
                usable.append((0, len(entry.owner), entry, state))
            elif state == "stale":
                allowed = (
                    (entry.kind == "positive" and self.policy.serve_stale_positive)
                    or (entry.kind == "negative" and self.policy.serve_stale_negative)
                )
                if allowed:
                    usable.append((1, len(entry.owner), entry, state))
        if not usable:
            return None, "miss"
        # Fresh before stale; exact/longer owner before broad/shorter owner.
        usable.sort(key=lambda x: (x[0], -x[1]))
        _, _, entry, state = usable[0]
        entry.served_count += 1
        return entry, ("fresh" if state == "fresh" else "stale")

    def resolve(self, qname: str, qtype: int, ctx: ResolveContext) -> Message:
        qname = fqdn(qname)
        entry, hit = self.lookup(qname, qtype, ctx.now)
        if entry is not None:
            ctx.trace_event(
                level_id=self.id,
                level_label=self.policy.label,
                layer=self.layer,
                action="HIT_" + hit.upper(),
                owner=entry.owner,
                kind=entry.kind,
                scope=entry.scope,
                rcode=entry.rcode,
                stored_at=entry.stored_at,
                expires_at=entry.expires_at,
                stale_until=entry.stale_until,
                effective_ttl=entry.effective_ttl,
            )
            if hit == "stale" and not entry.refresh_pending:
                entry.refresh_pending = True
                ctx.schedule_background_refresh(
                    self, qname, qtype, self.policy.background_refresh_delay, entry
                )
            return self.message_from_entry(entry, qname, qtype, ctx.now, stale=(hit == "stale"))

        ctx.trace_event(
            level_id=self.id,
            level_label=self.policy.label,
            layer=self.layer,
            action="MISS",
            qname=qname,
        )
        response = self.query_upstream(qname, qtype, ctx)
        stored = self.store_response(qname, qtype, response, ctx.now, ctx)
        if stored is not None:
            return self.message_from_entry(stored, qname, qtype, ctx.now)
        return response

    # -------------------------------------------------------------- upstream
    def query_upstream(self, qname: str, qtype: int, ctx: ResolveContext) -> Message:
        if self.iterative:
            return self.iterative_resolve(qname, qtype, ctx)
        if self.upstream is None:
            raise RuntimeError(f"node {self.id} has no upstream and is not iterative")
        request = Message.query(qname, qtype, rd=1)
        return ctx.bus.exchange(
            request, sender_id=self.id, receiver=self.upstream, ctx=ctx
        )

    def iterative_resolve(self, qname: str, qtype: int, ctx: ResolveContext) -> Message:
        assert self.root is not None
        request = Message.query(qname, qtype, rd=0)
        response = ctx.bus.exchange(request, sender_id=self.id, receiver=self.root, ctx=ctx)
        ctx.trace_event(level_id=self.id, action="ITERATIVE_ROOT", rcode=response.rcode_name)

        for hop in range(6):
            q = response.first_question()
            if response.aa == 1 or response.answers or response.rcode in (2, 3, 5):
                return response
            ns_targets = [rr.parsed for rr in response.authority if rr.rtype == 2 and isinstance(rr.parsed, str)]
            glue = {
                rr.name: rr.parsed
                for rr in response.additional
                if rr.rtype == TYPE_A and isinstance(rr.parsed, str)
            }
            address = None
            ns_used = None
            for ns in ns_targets:
                if ns in glue:
                    address = glue[ns]
                    ns_used = ns
                    break
            if address is None:
                # Our simulated referrals always include glue. Keeping this
                # explicit prevents an infinite/ambiguous resolution path.
                raise RuntimeError(f"missing glue for {qname}: NS={ns_targets}")
            request = Message.query(qname, qtype, rd=0)
            response = ctx.bus.exchange_address(
                request, sender_id=self.id, address=address, ctx=ctx
            )
            ctx.trace_event(
                level_id=self.id,
                action="ITERATIVE_HOP",
                via_ns=ns_used,
                address=address,
                rcode=response.rcode_name,
                aa=response.aa,
            )
        raise RuntimeError("too many DNS referral hops")

    # --------------------------------------------------------------- storing
    @staticmethod
    def _rr_brief(rr: RR) -> Dict[str, Any]:
        return {"name": rr.name, "type": rr.type_name, "ttl": rr.ttl, "data": rr.text()}

    def _remove_same(self, qname: str, qtype: int, negative: bool) -> None:
        if negative:
            self.entries = [
                e for e in self.entries if not (e.kind == "negative" and e.owner == fqdn(qname))
            ]
        else:
            self.entries = [
                e
                for e in self.entries
                if not (e.kind == "positive" and e.owner == fqdn(qname) and e.qtype == qtype)
            ]

    def store_response(
        self, qname: str, qtype: int, response: Message, now: int, ctx: Optional[ResolveContext] = None
    ) -> Optional[CacheEntry]:
        qname = fqdn(qname)
        relevant = [rr for rr in response.answers if rr.rtype in (TYPE_A, TYPE_AAAA, TYPE_CNAME)]
        is_positive = response.rcode == 0 and bool(relevant)

        if response.rcode in (2, 5):
            # Server failures are not treated as long negative entries in this
            # model; incident reasoning is driven by authoritative NXDOMAIN.
            return None

        if is_positive:
            base_ttl = min(int(rr.ttl) for rr in relevant)
            effective = self.policy.clamp_positive(base_ttl)
            stale_until = now + effective
            if self.policy.serve_stale_positive and self.policy.stale_ttl > 0:
                stale_until = now + effective + self.policy.stale_ttl
            entry = CacheEntry(
                owner=qname,
                qtype=qtype,
                kind="positive",
                rcode=0,
                authoritative_ttl=base_ttl,
                effective_ttl=effective,
                stored_at=now,
                expires_at=now + effective,
                stale_until=stale_until,
                scope="exact",
                answers=[self._rr_brief(rr) for rr in response.answers],
                rrs=list(response.answers),
                source=getattr(response, "_sender", "upstream"),
                last_event="store-positive",
            )
            self._remove_same(qname, qtype, negative=False)
            self.entries.append(entry)
            if ctx:
                ctx.trace_event(
                    level_id=self.id,
                    level_label=self.policy.label,
                    layer=self.layer,
                    action="STORE_POSITIVE",
                    base_ttl=base_ttl,
                    effective_ttl=effective,
                    expires_at=entry.expires_at,
                )
            return entry

        # NXDOMAIN or NODATA. RFC 2308 derives the negative TTL from SOA.
        soa_rr = next((rr for rr in response.authority if rr.rtype == TYPE_SOA), None)
        if soa_rr is not None and isinstance(soa_rr.parsed, dict):
            base_negative = min(int(soa_rr.ttl), int(soa_rr.parsed.get("minimum", 0)))
            soa_brief = self._rr_brief(soa_rr)
        else:
            base_negative = self.policy.fallback_negative_ttl
            soa_brief = None
        effective = self.policy.clamp_negative(base_negative)
        stale_until = now + effective
        if self.policy.serve_stale_negative and self.policy.stale_ttl > 0:
            stale_until = now + effective + self.policy.stale_ttl
        scope = "subtree" if self.policy.negative_subtree else "exact"
        entry = CacheEntry(
            owner=qname,
            qtype=qtype,
            kind="negative",
            rcode=response.rcode if response.rcode in (0, 3) else 3,
            authoritative_ttl=base_negative,
            effective_ttl=effective,
            stored_at=now,
            expires_at=now + effective,
            stale_until=stale_until,
            scope=scope,
            answers=[],
            soa=soa_brief,
            soa_rr=soa_rr,
            last_event="store-negative",
        )
        self._remove_same(qname, qtype, negative=True)
        self.entries.append(entry)
        if ctx:
            ctx.trace_event(
                level_id=self.id,
                level_label=self.policy.label,
                layer=self.layer,
                action="STORE_NEGATIVE",
                rcode=response.rcode_name,
                base_negative_ttl=base_negative,
                effective_negative_ttl=effective,
                scope=scope,
                expires_at=entry.expires_at,
                stale_until=entry.stale_until,
            )
        return entry

    def message_from_entry(
        self, entry: CacheEntry, qname: str, qtype: int, now: int, stale: bool = False
    ) -> Message:
        if stale:
            ttl = max(0, int(self.policy.stale_reply_ttl))
        else:
            ttl = max(0, entry.expires_at - now)
        resp = Message(qr=1, aa=0, ra=1, rcode=entry.rcode)
        q = Message.query(qname, qtype).questions[0]
        resp.questions = [q]
        if entry.kind == "positive":
            for rr in entry.rrs:
                resp.answers.append(replace(rr, ttl=ttl))
        elif entry.soa_rr is not None:
            resp.authority.append(replace(entry.soa_rr, ttl=ttl))
        return resp

    # --------------------------------------------------------- background I/O
    def background_refresh(self, qname: str, qtype: int, entry: CacheEntry, ctx: ResolveContext) -> None:
        if not any(e is entry for e in self.entries):
            return
        entry.refresh_pending = False
        ctx.background = True
        ctx.trace_event(
            level_id=self.id,
            level_label=self.policy.label,
            action="BACKGROUND_REFRESH_START",
            owner=entry.owner,
        )
        try:
            response = self.query_upstream(qname, qtype, ctx)
            new_entry = self.store_response(qname, qtype, response, ctx.now, ctx)
            ctx.trace_event(
                level_id=self.id,
                action="BACKGROUND_REFRESH_DONE",
                result="stored" if new_entry else "un cached",
                rcode=response.rcode_name,
            )
        except Exception as exc:  # A background failure must not kill the event loop.
            ctx.trace_event(level_id=self.id, action="BACKGROUND_REFRESH_ERROR", error=str(exc))

    # --------------------------------------------------------------- purge API
    def purge(
        self,
        qname: Optional[str] = None,
        subtree: bool = False,
        now: Optional[int] = None,
        covering: bool = False,
        qtype: int = TYPE_A,
    ) -> int:
        if qname is None:
            count = len(self.entries)
            self.entries = []
        else:
            owner = fqdn(qname)
            kept: List[CacheEntry] = []
            count = 0
            for e in self.entries:
                remove = e.owner == owner
                if subtree and (owner == e.owner or e.owner.endswith("." + owner)):
                    remove = True
                if covering and e.covers(owner, qtype):
                    remove = True
                if remove:
                    count += 1
                else:
                    kept.append(e)
            self.entries = kept
        self.purge_log.append({"time": now, "qname": qname, "subtree": subtree, "removed": count})
        return count

    def snapshot(self, now: int) -> List[Dict[str, Any]]:
        return [e.to_dict(now) for e in sorted(self.entries, key=lambda e: (e.expires_at, e.owner))]
