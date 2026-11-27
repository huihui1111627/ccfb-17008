"""DNS wire format (RFC 1035) encoder/decoder.

Dependency-free: every query and answer in the simulator is serialised to real
DNS packet bytes and parsed back, including label compression pointers.  The
record types the lab needs are implemented (A, AAAA, NS, CNAME, SOA, PTR, TXT,
OPT); unknown types round-trip as opaque rdata.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

# ---------------------------------------------------------------------------
# Record types and classes
# ---------------------------------------------------------------------------
TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
TYPE_SOA = 6
TYPE_PTR = 12
TYPE_TXT = 16
TYPE_AAAA = 28
TYPE_OPT = 41
TYPE_ANY = 255

TYPE_NAMES = {
    TYPE_A: "A",
    TYPE_NS: "NS",
    TYPE_CNAME: "CNAME",
    TYPE_SOA: "SOA",
    TYPE_PTR: "PTR",
    TYPE_TXT: "TXT",
    TYPE_AAAA: "AAAA",
    TYPE_OPT: "OPT",
    TYPE_ANY: "ANY",
}
NAME_TO_TYPE = {v: k for k, v in TYPE_NAMES.items() if k != TYPE_ANY}

CLASS_IN = 1

RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_NOTIMP = 4
RCODE_REFUSED = 5

RCODE_NAMES = {
    RCODE_NOERROR: "NOERROR",
    RCODE_FORMERR: "FORMERR",
    RCODE_SERVFAIL: "SERVFAIL",
    RCODE_NXDOMAIN: "NXDOMAIN",
    RCODE_NOTIMP: "NOTIMP",
    RCODE_REFUSED: "REFUSED",
}

# Header flag bits
FLAG_QR = 0x8000
FLAG_AA = 0x0400
FLAG_TC = 0x0200
FLAG_RD = 0x0100
FLAG_RA = 0x0080
FLAG_AD = 0x0020
FLAG_CD = 0x0010


def normalize_name(name: str) -> str:
    """Canonical form used throughout the simulator: lowercase, no trailing dot."""
    name = (name or "").strip().lower()
    while name.startswith("."):
        name = name[1:]
    while name.endswith("."):
        name = name[:-1]
    return name


def labels(name: str) -> List[str]:
    name = normalize_name(name)
    return name.split(".") if name else []


def parent_name(name: str) -> str:
    name = normalize_name(name)
    if "." not in name:
        return ""
    return name.split(".", 1)[1]


def is_subdomain(child: str, ancestor: str) -> bool:
    child = normalize_name(child)
    ancestor = normalize_name(ancestor)
    if not ancestor:
        return True
    return child == ancestor or child.endswith("." + ancestor)


def ancestors(name: str) -> List[str]:
    """Self, parent, grandparent ... up to (excluding) root."""
    out = []
    name = normalize_name(name)
    while name:
        out.append(name)
        name = parent_name(name)
    return out


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


@dataclass
class Question:
    name: str
    qtype: int = TYPE_A
    qclass: int = CLASS_IN

    def to_dict(self):
        return {"name": self.name, "type": TYPE_NAMES.get(self.qtype, str(self.qtype))}


@dataclass
class RR:
    name: str
    rtype: int
    rclass: int
    ttl: int
    rdata: object  # str for A/AAAA/NS/CNAME/PTR, tuple for SOA, str for TXT

    def to_dict(self):
        return {
            "name": self.name,
            "type": TYPE_NAMES.get(self.rtype, str(self.rtype)),
            "class": self.rclass,
            "ttl": self.ttl,
            "rdata": rr_rdata_text(self),
        }

    def copy_with_ttl(self, ttl: int) -> "RR":
        return RR(self.name, self.rtype, self.rclass, max(0, int(ttl)), self.rdata)


@dataclass
class Message:
    id: int = 0
    flags: int = 0
    questions: List[Question] = field(default_factory=list)
    answers: List[RR] = field(default_factory=list)
    authority: List[RR] = field(default_factory=list)
    additional: List[RR] = field(default_factory=list)

    # ---- flag helpers -----------------------------------------------------
    @property
    def is_response(self) -> bool:
        return bool(self.flags & FLAG_QR)

    @property
    def rcode(self) -> int:
        return self.flags & 0x000F

    def set_rcode(self, rcode: int) -> None:
        self.flags = (self.flags & ~0x000F) | (rcode & 0x000F)

    @property
    def aa(self) -> bool:
        return bool(self.flags & FLAG_AA)

    def set_aa(self, value: bool = True) -> None:
        self.flags = (self.flags | FLAG_AA) if value else (self.flags & ~FLAG_AA)

    def to_dict(self):
        return {
            "id": self.id,
            "rcode": RCODE_NAMES.get(self.rcode, str(self.rcode)),
            "flags": hex(self.flags),
            "question": [q.to_dict() for q in self.questions],
            "answer": [rr.to_dict() for rr in self.answers],
            "authority": [rr.to_dict() for rr in self.authority],
            "additional": [rr.to_dict() for rr in self.additional],
        }


def rr_rdata_text(rr: RR) -> str:
    if rr.rtype == TYPE_SOA and isinstance(rr.rdata, tuple):
        mname, rname, serial, refresh, retry, expire, minimum = rr.rdata
        return f"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
    if isinstance(rr.rdata, bytes):
        return rr.rdata.hex()
    return str(rr.rdata)


# ---------------------------------------------------------------------------
# Encoding
# ---------------------------------------------------------------------------


def _encode_name(name: str, offsets: dict, out: bytearray, compress: bool = True) -> None:
    """Write a domain name, optionally using compression pointers."""
    name = normalize_name(name)
    if not name:
        out.append(0)
        return
    parts = name.split(".")
    for i, part in enumerate(parts):
        if len(part) > 63:
            raise ValueError(f"label too long: {part!r}")
        suffix = ".".join(parts[i:])
        if compress and suffix in offsets:
            out.extend(struct.pack("!H", 0xC000 | offsets[suffix]))
            return
        if compress and len(out) < 0x3FFF:
            offsets[suffix] = len(out)
        out.append(len(part))
        out.extend(part.encode("ascii"))
    out.append(0)


def _encode_rdata(rr: RR, offsets: dict, out: bytearray, compress: bool) -> None:
    if rr.rtype == TYPE_A:
        out.extend(_encode_ipv4(str(rr.rdata)))
    elif rr.rtype == TYPE_AAAA:
        out.extend(_encode_ipv6(str(rr.rdata)))
    elif rr.rtype in (TYPE_NS, TYPE_CNAME, TYPE_PTR):
        _encode_name(str(rr.rdata), offsets, out, compress)
    elif rr.rtype == TYPE_SOA:
        mname, rname, serial, refresh, retry, expire, minimum = rr.rdata
        _encode_name(mname, offsets, out, compress)
        _encode_name(rname, offsets, out, compress)
        out.extend(struct.pack("!IIIII", serial, refresh, retry, expire, minimum))
    elif rr.rtype == TYPE_TXT:
        text = str(rr.rdata).encode("utf-8")[:255]
        out.append(len(text))
        out.extend(text)
    elif isinstance(rr.rdata, bytes):
        out.extend(rr.rdata)
    else:
        raise ValueError(f"cannot encode rtype {rr.rtype} rdata {rr.rdata!r}")


def _encode_ipv4(text: str) -> bytes:
    parts = text.split(".")
    if len(parts) != 4:
        raise ValueError(f"bad IPv4 {text!r}")
    return bytes(int(p) for p in parts)


def _encode_ipv6(text: str) -> bytes:
    # Minimal but correct IPv6 textual -> 16 bytes.
    compressed = text.count("::") == 1
    if compressed:
        head, tail = text.split("::")
        head_parts = head.split(":") if head else []
        tail_parts = tail.split(":") if tail else []
        missing = 8 - len(head_parts) - len(tail_parts)
        groups = head_parts + ["0"] * missing + tail_parts
    else:
        groups = text.split(":")
    if len(groups) != 8:
        raise ValueError(f"bad IPv6 {text!r}")
    return b"".join(struct.pack("!H", int(g, 16)) for g in groups)


def _encode_rr(rr: RR, offsets: dict, out: bytearray, compress: bool) -> None:
    _encode_name(rr.name, offsets, out, compress)
    out.extend(struct.pack("!HHIH", rr.rtype, rr.rclass, rr.ttl & 0xFFFFFFFF, 0))  # rdlength placeholder
    rd_start = len(out)
    _encode_rdata(rr, offsets, out, compress)
    rdlen = len(out) - rd_start
    struct.pack_into("!H", out, rd_start - 2, rdlen)


def encode(msg: Message) -> bytes:
    """Serialise a Message to DNS wire bytes."""
    out = bytearray()
    flags = msg.flags
    out.extend(struct.pack("!HHHHHH", msg.id & 0xFFFF, flags,
                           len(msg.questions), len(msg.answers),
                           len(msg.authority), len(msg.additional)))
    # Offsets map is relative to the start of the packet. Questions are encoded
    # first so their names can be pointed at by answer/authority/additional RRs.
    offsets: dict = {}
    for q in msg.questions:
        _encode_name(q.name, offsets, out, compress=True)
        out.extend(struct.pack("!HH", q.qtype, q.qclass))
    for section in (msg.answers, msg.authority, msg.additional):
        for rr in section:
            _encode_rr(rr, offsets, out, compress=True)
    return bytes(out)


# ---------------------------------------------------------------------------
# Decoding
# ---------------------------------------------------------------------------


def _decode_name(data: bytes, offset: int, depth: int = 0) -> Tuple[str, int]:
    """Decode a possibly-compressed name. Returns (name, offset_after_name)."""
    if depth > 20:
        raise ValueError("compression pointer loop")
    parts: List[str] = []
    consumed_to = None
    while True:
        if offset >= len(data):
            raise ValueError("truncated name")
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 2 > len(data):
                raise ValueError("truncated pointer")
            ptr = struct.unpack("!H", data[offset : offset + 2])[0] & 0x3FFF
            if consumed_to is None:
                consumed_to = offset + 2
            name, _ = _decode_name(data, ptr, depth + 1)
            if name:
                parts.append(name)
            offset = consumed_to
            break
        if length & 0xC0:
            raise ValueError("unsupported label type")
        offset += 1
        label = data[offset : offset + length]
        parts.append(label.decode("ascii", "replace"))
        offset += length
    name = ".".join(p for p in parts if p)
    return name, (consumed_to if consumed_to is not None else offset)


def _decode_rdata(data: bytes, rtype: int, rclass: int, rdlength: int, offset: int) -> object:
    end = offset + rdlength
    if rtype == TYPE_A:
        if rdlength != 4:
            raise ValueError("bad A rdlength")
        return ".".join(str(b) for b in data[offset:end])
    if rtype == TYPE_AAAA:
        if rdlength != 16:
            raise ValueError("bad AAAA rdlength")
        raw = data[offset:end]
        groups = [f"{struct.unpack('!H', raw[i*2:i*2+2])[0]:x}" for i in range(8)]
        return ":".join(groups)
    if rtype in (TYPE_NS, TYPE_CNAME, TYPE_PTR):
        name, after = _decode_name(data, offset)
        return name
    if rtype == TYPE_SOA:
        mname, p = _decode_name(data, offset)
        rname, p2 = _decode_name(data, p)
        serial, refresh, retry, expire, minimum = struct.unpack("!IIIII", data[p2:p2 + 20])
        return (mname, rname, serial, refresh, retry, expire, minimum)
    if rtype == TYPE_TXT:
        return data[offset:end].decode("utf-8", "replace")
    return data[offset:end]


def decode(data: bytes) -> Message:
    """Parse DNS wire bytes into a Message."""
    if len(data) < 12:
        raise ValueError("short packet")
    msg_id, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    msg = Message(id=msg_id, flags=flags)
    offset = 12
    for _ in range(qd):
        name, offset = _decode_name(data, offset)
        qtype, qclass = struct.unpack("!HH", data[offset : offset + 4])
        offset += 4
        msg.questions.append(Question(name, qtype, qclass))
    for section, count in ((msg.answers, an), (msg.authority, ns), (msg.additional, ar)):
        for _ in range(count):
            name, offset = _decode_name(data, offset)
            rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
            offset += 10
            rdata = _decode_rdata(data, rtype, rclass, rdlength, offset)
            offset += rdlength
            section.append(RR(name, rtype, rclass, ttl, rdata))
    return msg


# ---------------------------------------------------------------------------
# Convenience constructors
# ---------------------------------------------------------------------------


def make_query(qname: str, qtype: int, want_recursion: bool = True) -> Message:
    return Message(
        id=0,
        flags=FLAG_RD if want_recursion else 0,
        questions=[Question(normalize_name(qname), qtype, CLASS_IN)],
    )


def make_soa_rr(zone: str, ttl: int, mname: str, rname: str, serial: int,
                refresh: int, retry: int, expire: int, minimum: int) -> RR:
    return RR(zone, TYPE_SOA, CLASS_IN, ttl, (mname, rname, serial, refresh, retry, expire, minimum))


def rr_packets(rr: RR) -> int:
    """Rough byte size of an RR when encoded, for trace display."""
    return 10 + len(rr_rdata_text(rr))
