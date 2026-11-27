"""Zone data model: zones, SOA (incl. MINIMUM/negative TTL), RRsets, change ops.

The `negative_ttl` field of a zone is the SOA MINIMUM value that RFC 2308 uses
as the cache lifetime for NXDOMAIN and NODATA answers.  The simulator also
supports the (common, non-standard) BIND "minimum-ttl override" some operators
put in front of it, and per-cache caps; those live on the cache profiles.
"""
from __future__ import annotations

import copy as _copy
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

from . import wire
from .wire import RR, TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_NS, TYPE_SOA, TYPE_TXT, CLASS_IN


@dataclass
class Soa:
    mname: str
    rname: str
    serial: int = 1
    refresh: int = 3600
    retry: int = 600
    expire: int = 86400
    negative_ttl: int = 300  # SOA MINIMUM: how long a negative answer may be cached
    ttl: int = 1800          # TTL on the SOA record itself (also caps negative TTL)

    def to_rr(self, zone: str, ttl: int = 1800) -> RR:
        return RR(zone, TYPE_SOA, CLASS_IN, ttl,
                  (self.mname, self.rname, self.serial, self.refresh,
                   self.retry, self.expire, self.negative_ttl))


@dataclass
class Zone:
    """A DNS zone held by one authority. ``apex`` names are normalised."""
    apex: str
    soa: Soa
    # name -> type -> list of rdata (RRset).  Owner names must be inside apex.
    records: Dict[str, Dict[int, List[str]]] = field(default_factory=dict)
    # name -> type -> ttl, overriding zone.default_ttl for that RRset
    ttls: Dict[str, Dict[int, int]] = field(default_factory=dict)
    # zone defaults for records without an explicit TTL (used by the web editor)
    default_ttl: int = 300
    # NS records are stored in records[apex][TYPE_NS] and also mirrored here
    nameservers: List[str] = field(default_factory=list)

    def add(self, name: str, rtype: int, rdata: str, ttl: Optional[int] = None) -> None:
        name = wire.normalize_name(name)
        self.records.setdefault(name, {}).setdefault(rtype, [])
        if rdata not in self.records[name][rtype]:
            self.records[name][rtype].append(rdata)
        if ttl is not None:
            self.ttls.setdefault(name, {})[rtype] = int(ttl)

    def remove(self, name: str, rtype: int, rdata: Optional[str] = None) -> None:
        name = wire.normalize_name(name)
        if name not in self.records:
            return
        if rtype not in self.records[name]:
            return
        if rdata is None:
            del self.records[name][rtype]
        else:
            self.records[name][rtype] = [r for r in self.records[name][rtype] if r != rdata]
            if not self.records[name][rtype]:
                del self.records[name][rtype]
        if not self.records[name]:
            del self.records[name]
        if name in self.ttls and rtype in self.ttls[name]:
            del self.ttls[name][rtype]
            if not self.ttls[name]:
                del self.ttls[name]

    def ttl_for(self, name: str, rtype: int) -> int:
        name = wire.normalize_name(name)
        return int(self.ttls.get(name, {}).get(rtype, self.default_ttl))

    def remove_name(self, name: str) -> None:
        """Remove the owner entirely: all RRsets, so the name ceases to exist."""
        name = wire.normalize_name(name)
        self.records.pop(name, None)
        self.ttls.pop(name, None)

    def set_ttl(self, name: str, rtype: int, ttl: int) -> None:
        name = wire.normalize_name(name)
        if rtype in self.records.get(name, {}):
            self.ttls.setdefault(name, {})[rtype] = int(ttl)

    def copy(self) -> "Zone":
        z = Zone(apex=self.apex, soa=_copy.deepcopy(self.soa),
                 default_ttl=self.default_ttl, nameservers=list(self.nameservers))
        z.records = {n: {t: list(rs) for t, rs in types.items()}
                     for n, types in self.records.items()}
        z.ttls = {n: dict(t) for n, t in self.ttls.items()}
        return z

    def rrsets(self, name: str) -> Dict[int, List[str]]:
        return self.records.get(wire.normalize_name(name), {})

    def has_name(self, name: str) -> bool:
        """Does the name exist at all in this zone (any type, incl. empty non-terminal)?"""
        name = wire.normalize_name(name)
        if name in self.records:
            return True
        # Empty non-terminals exist if any record is below the name.
        # The zone data here only holds real owner names; authority code computes
        # ENT existence separately for NODATA vs NXDOMAIN.
        return False

    def existing_name(self, name: str) -> bool:
        """True if the name exists (owner or empty non-terminal)."""
        name = wire.normalize_name(name)
        if name in self.records:
            return True
        prefix = name + "."
        return any(owner.startswith(prefix) for owner in self.records)

    def serial(self) -> int:
        return self.soa.serial


# ---------------------------------------------------------------------------
# Building a zone from a compact spec
# ---------------------------------------------------------------------------


def build_zone(apex: str, records: Iterable[Tuple[str, str, str, Optional[int]]],
               negative_ttl: int = 300, default_ttl: int = 300,
               nameservers: Optional[List[str]] = None,
               soa_mname: Optional[str] = None) -> Zone:
    apex = wire.normalize_name(apex)
    soa = Soa(mname=soa_mname or f"ns1.{apex}", rname=f"hostmaster.{apex}",
              negative_ttl=negative_ttl)
    zone = Zone(apex=apex, soa=soa, default_ttl=default_ttl)
    ns = nameservers or [f"ns1.{apex}", f"ns2.{apex}"]
    zone.nameservers = list(ns)
    for owner, rtype_name, rdata, ttl in records:
        rtype = wire.NAME_TO_TYPE.get(rtype_name.upper())
        if rtype is None:
            continue
        zone.add(owner, rtype, rdata, ttl)
    for nsname in ns:
        zone.add(apex, TYPE_NS, nsname)
    return zone


# ---------------------------------------------------------------------------
# Record change operations
# ---------------------------------------------------------------------------

# Supported op kinds.  Every exercise op compiles down to a sequence of these.


@dataclass
class ChangeOp:
    """One atomic zone edit, scheduled at absolute simulation time ``at`` (s)."""
    at: float
    kind: str            # "add" | "del" | "set" | "set_negative_ttl" | "set_soa_ttl"
    zone: str
    name: str = ""
    rtype: str = "A"
    rdata: str = ""
    value: Optional[float] = None
    ttl: Optional[int] = None

    def describe(self) -> str:
        if self.kind in ("add", "del", "set"):
            verb = {"add": "增加", "del": "删除", "set": "改为"}[self.kind]
            s = f"t={self.at:g}s {verb} {self.name} {self.rtype} {self.rdata}".strip()
            if self.ttl is not None:
                s += f" (TTL {self.ttl}s)"
            return s
        if self.kind == "set_negative_ttl":
            return f"t={self.at:g}s 将 {self.zone} 的否定缓存 TTL 设为 {self.value:g}s"
        if self.kind == "set_soa_ttl":
            return f"t={self.at:g}s 将 {self.zone} 的 SOA TTL 设为 {self.value:g}s"
        if self.kind == "set_default_ttl":
            return f"t={self.at:g}s 将 {self.zone} 的默认记录 TTL 设为 {self.value:g}s"
        return f"{self.kind} {self.zone} {self.name}"


def apply_change(zone: Zone, op: ChangeOp) -> None:
    assert wire.normalize_name(op.zone) == zone.apex, "op targets the wrong zone"
    if op.kind == "add":
        t = wire.NAME_TO_TYPE.get(op.rtype.upper(), TYPE_A)
        zone.add(op.name, t, op.rdata, op.ttl)
    elif op.kind == "del":
        if op.rtype.upper() in ("ANY", "*", "") or op.rtype is None:
            # Delete the whole owner name (all RRsets).  This is what a change
            # window that removes "the record" does: the name stops existing
            # and the authority answers NXDOMAIN.
            zone.remove_name(op.name)
        else:
            t = wire.NAME_TO_TYPE.get(op.rtype.upper(), TYPE_A)
            zone.remove(op.name, t, op.rdata or None)
    elif op.kind == "set":
        t = wire.NAME_TO_TYPE.get(op.rtype.upper(), TYPE_A)
        zone.remove(op.name, t, None)
        zone.add(op.name, t, op.rdata, op.ttl)
    elif op.kind == "set_ttl":
        t = wire.NAME_TO_TYPE.get(op.rtype.upper(), TYPE_A)
        zone.set_ttl(op.name, t, int(op.value or 0))
    elif op.kind == "set_negative_ttl":
        zone.soa.negative_ttl = int(op.value or 0)
    elif op.kind == "set_soa_ttl":
        zone.default_ttl = int(op.value or 0)
    elif op.kind == "set_default_ttl":
        zone.default_ttl = int(op.value or 0)
    else:
        raise ValueError(f"unknown change op kind {op.kind!r}")
    # every edit bumps the serial
    zone.soa.serial += 1
