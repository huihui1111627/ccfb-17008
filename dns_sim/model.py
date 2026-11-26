"""Domain objects for zones, records, change plans and run observations."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from .wire import TYPE_A, NAME_TYPES, fqdn


@dataclass
class Record:
    name: str
    value: str
    rtype: str = "A"
    ttl: int = 300

    def key(self) -> tuple:
        return (fqdn(self.name), NAME_TYPES.get(self.rtype, TYPE_A), self.value)


@dataclass
class Zone:
    name: str
    records: List[Record] = field(default_factory=list)
    minimum: int = 300
    soa_ttl: int = 3600
    explicit_negative_ttl: Optional[int] = None
    authority_id: str = "auth-main"
    mname: str = "ns1.simdns.lab."
    rname: str = "dnsadmin.simdns.lab."
    serial: int = 2026112701

    def __post_init__(self) -> None:
        self.name = fqdn(self.name)

    @property
    def negative_ttl(self) -> int:
        """RFC 2308 negative TTL: min(SOA RR TTL, SOA MINIMUM)."""
        if self.explicit_negative_ttl is not None:
            return max(0, int(self.explicit_negative_ttl))
        return max(0, min(int(self.soa_ttl), int(self.minimum)))

    def records_for(self, name: str, rtype: str = "A") -> List[Record]:
        qname = fqdn(name)
        return [r for r in self.records if fqdn(r.name, self.name) == qname and r.rtype.upper() == rtype.upper()]

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["negative_ttl"] = self.negative_ttl
        d["record_count"] = len(self.records)
        return d


@dataclass
class LookupResult:
    kind: str  # answer | nxdomain | nodata | out_of_scope
    zone: Optional[Zone] = None
    records: List[Record] = field(default_factory=list)


class Environment:
    """Mutable collection of zones. A fresh environment is built per run."""

    def __init__(self, zones: Optional[List[Zone]] = None) -> None:
        self.zones: Dict[str, Zone] = {}
        self.applied: List[Dict[str, Any]] = []
        for zone in zones or []:
            self.add_zone(zone)

    def add_zone(self, zone: Zone) -> None:
        self.zones[zone.name] = zone

    def zone_for(self, name: str) -> Optional[Zone]:
        q = fqdn(name)
        best: Optional[Zone] = None
        for origin, zone in self.zones.items():
            if q == origin or q.endswith("." + origin):
                if best is None or len(origin) > len(best.name):
                    best = zone
        return best

    def lookup(self, name: str, rtype: str = "A") -> LookupResult:
        zone = self.zone_for(name)
        if zone is None:
            return LookupResult("out_of_scope")
        records = zone.records_for(name, rtype)
        if records:
            return LookupResult("answer", zone, records)
        # Any record/name with another type means NODATA rather than NXDOMAIN.
        qname = fqdn(name)
        name_exists = any(fqdn(r.name, zone.name) == qname for r in zone.records)
        if name_exists or qname == zone.name:
            return LookupResult("nodata", zone)
        return LookupResult("nxdomain", zone)

    def apply(self, op: "ChangeOp", now: Optional[int] = None) -> None:
        action = op.action
        name = fqdn(op.name)
        zone = self.zone_for(name)
        if zone is None:
            raise KeyError(f"no authoritative zone matches {name}")

        if action in {"delete", "delete_a", "remove"}:
            before = len(zone.records)
            if op.value is None:
                zone.records = [
                    r
                    for r in zone.records
                    if not (fqdn(r.name, zone.name) == name and r.rtype.upper() == op.rtype.upper())
                ]
            else:
                zone.records = [
                    r
                    for r in zone.records
                    if not (
                        fqdn(r.name, zone.name) == name
                        and r.rtype.upper() == op.rtype.upper()
                        and r.value == op.value
                    )
                ]
            if len(zone.records) == before:
                op.note = (op.note + "；删除时记录原本不存在").strip("；")

        elif action in {"add", "add_a", "create"}:
            if op.value is None:
                raise ValueError("add operation requires value")
            exists = any(
                fqdn(r.name, zone.name) == name
                and r.rtype.upper() == op.rtype.upper()
                and r.value == op.value
                for r in zone.records
            )
            if not exists:
                zone.records.append(Record(op.name, op.value, op.rtype, op.ttl or 300))

        elif action in {"replace", "repoint", "replace_a"}:
            if op.value is None:
                raise ValueError("repoint operation requires new value")
            old_values = set()
            kept: List[Record] = []
            for r in zone.records:
                if fqdn(r.name, zone.name) == name and r.rtype.upper() == op.rtype.upper():
                    if op.old_value is None or r.value == op.old_value:
                        old_values.add(r.value)
                        continue
                kept.append(r)
            zone.records = kept
            zone.records.append(Record(op.name, op.value, op.rtype, op.ttl or 300))
            op.note = (op.note + f"；替换旧值 {sorted(old_values) or ['(全部)']}").strip("；")

        elif action == "set_ttl":
            if op.ttl is None:
                raise ValueError("set_ttl requires ttl")
            for r in zone.records:
                if fqdn(r.name, zone.name) == name:
                    r.ttl = int(op.ttl)

        elif action == "set_negative_ttl":
            if op.ttl is None:
                raise ValueError("set_negative_ttl requires ttl")
            zone.minimum = int(op.ttl)
            zone.explicit_negative_ttl = None

        elif action == "set_explicit_negative_ttl":
            if op.ttl is None:
                raise ValueError("ttl required")
            zone.explicit_negative_ttl = int(op.ttl)

        elif action in {"backend_down", "backend_up", "traffic_shift", "wait"}:
            # Operational/business events do not modify zone data. They are
            # retained in the operation timeline for service-outage scoring.
            pass

        else:
            raise ValueError(f"unknown change action: {action}")

        zone.serial += 1
        self.applied.append({"at": now if now is not None else op.at, "action": action, "name": name})

    def clone(self) -> "Environment":
        # dataclasses contain only simple lists, so deepcopy is sufficient and
        # keeps each simulated path isolated.
        import copy

        return copy.deepcopy(self)


@dataclass
class ChangeOp:
    at: int
    action: str
    name: str
    value: Optional[str] = None
    old_value: Optional[str] = None
    ttl: Optional[int] = None
    rtype: str = "A"
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Scenario:
    id: str
    title: str
    category: str
    target: str
    ops: List[ChangeOp]
    description: str = ""
    desired_value: Optional[str] = None
    old_value: Optional[str] = None
    old_backend_down_at: Optional[int] = None
    probe_names: List[str] = field(default_factory=list)
    path_ids: Optional[List[str]] = None
    warmup: int = 14400
    horizon: int = 28800
    query_interval: Optional[int] = None
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["ops"] = [op if isinstance(op, dict) else asdict(op) for op in self.ops]
        return d
