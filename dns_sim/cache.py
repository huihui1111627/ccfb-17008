"""Cache policy profiles and cache-entry state math."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class PurgeInfo:
    purgeable: bool
    control: str  # local-api, mdm, user-action, operator-api, wait-only
    methods: List[str] = field(default_factory=list)
    propagation_s: int = 0
    remote: bool = False
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CachePolicy:
    id: str
    label: str
    layer: str  # app | os | router | forwarder | recursor
    positive_min_ttl: int = 0
    positive_max_ttl: int = 86400
    negative_min_ttl: int = 0
    negative_max_ttl: int = 10800
    fallback_negative_ttl: int = 60
    serve_stale_positive: bool = False
    serve_stale_negative: bool = False
    stale_ttl: int = 0
    background_refresh_delay: int = 1
    negative_subtree: bool = False
    # When true, cached answers are advertised with their clamped/remaining TTL.
    propagate_clamped_ttl: bool = True
    stale_reply_ttl: int = 1
    purge: Optional[PurgeInfo] = None
    behavior_note: str = ""

    def clamp_positive(self, ttl: int) -> int:
        return max(self.positive_min_ttl, min(self.positive_max_ttl, max(0, int(ttl))))

    def clamp_negative(self, ttl: int) -> int:
        return max(self.negative_min_ttl, min(self.negative_max_ttl, max(0, int(ttl))))

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        if self.purge is not None:
            d["purge"] = self.purge.to_dict()
        return d


@dataclass
class CacheEntry:
    owner: str
    qtype: int
    kind: str  # positive | negative
    rcode: int
    authoritative_ttl: int
    effective_ttl: int
    stored_at: int
    expires_at: int
    stale_until: int
    scope: str = "exact"  # exact | subtree
    answers: List[Dict[str, Any]] = field(default_factory=list)
    soa: Optional[Dict[str, Any]] = None
    # Live RR objects let a cache hit produce a real wire response. They are
    # excluded from JSON serialization.
    rrs: List[Any] = field(default_factory=list)
    soa_rr: Any = None
    source: str = ""
    served_count: int = 0
    refresh_pending: bool = False
    last_event: str = "store"

    def state_at(self, now: int) -> str:
        if now < self.expires_at:
            return "fresh"
        if now <= self.stale_until and self.stale_until > self.expires_at:
            return "stale"
        return "expired"

    def covers(self, qname: str, qtype: int, negative_name_agnostic: bool = True) -> bool:
        from .wire import fqdn

        owner = fqdn(self.owner)
        q = fqdn(qname)
        name_match = q == owner or (self.scope == "subtree" and q.endswith("." + owner))
        if not name_match:
            return False
        if self.kind == "negative" and negative_name_agnostic:
            return True
        return self.qtype == qtype

    def to_dict(self, now: Optional[int] = None) -> Dict[str, Any]:
        d = {
            "owner": self.owner,
            "qtype": self.qtype,
            "kind": self.kind,
            "rcode": self.rcode,
            "authoritative_ttl": self.authoritative_ttl,
            "effective_ttl": self.effective_ttl,
            "stored_at": self.stored_at,
            "expires_at": self.expires_at,
            "stale_until": self.stale_until,
            "scope": self.scope,
            "answers": self.answers,
            "soa": self.soa,
            "source": self.source,
            "served_count": self.served_count,
            "refresh_pending": self.refresh_pending,
            "last_event": self.last_event,
        }
        if now is not None:
            d["state"] = self.state_at(now)
            d["remaining_ttl"] = max(0, self.expires_at - now)
            d["stale_remaining"] = max(0, self.stale_until - now) if now >= self.expires_at else 0
        return d
