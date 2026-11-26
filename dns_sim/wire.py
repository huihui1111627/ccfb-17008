"""RFC 1035-style DNS wire codec used by the simulated packet bus.

Every simulated exchange packs a :class:`Message` to real DNS wire bytes and
unpacks it again at the receiving endpoint.  The implementation intentionally
covers the record types needed for negative-cache reasoning: A, AAAA, CNAME,
NS and SOA.
"""
from __future__ import annotations

import itertools
import socket
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
TYPE_SOA = 6
TYPE_PTR = 12
TYPE_AAAA = 28

CLASS_IN = 1

RCODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}
NAME_RCODES = {v: k for k, v in RCODE_NAMES.items()}

TYPE_NAMES = {
    TYPE_A: "A",
    TYPE_NS: "NS",
    TYPE_CNAME: "CNAME",
    TYPE_SOA: "SOA",
    TYPE_PTR: "PTR",
    TYPE_AAAA: "AAAA",
}
NAME_TYPES = {v: k for k, v in TYPE_NAMES.items()}

_id_counter = itertools.count(1000)


def fqdn(name: str, origin: str = "") -> str:
    """Return a canonical absolute-ish lower-case name with trailing dot."""
    if not name:
        return (origin or ".") if origin.endswith(".") else origin + "."
    n = name.strip().lower()
    if n == "@":
        n = origin
    elif origin and not n.endswith(".") and "." not in n:
        n = f"{n}.{origin}"
    if not n.endswith("."):
        n += "."
    return n


def parent_zone(name: str) -> str:
    n = fqdn(name)
    if n == ".":
        return "."
    parts = n.rstrip(".").split(".")
    if len(parts) <= 1:
        return "."
    return ".".join(parts[1:]) + "."


def encode_name(name: str) -> bytes:
    n = fqdn(name)
    if n == ".":
        return b"\x00"
    out = bytearray()
    for label in n[:-1].split("."):
        raw = label.encode("idna") if not label.isascii() else label.encode("ascii")
        if len(raw) > 63:
            raise ValueError(f"DNS label too long: {label!r}")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def decode_name(data: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    pos = offset
    next_offset: Optional[int] = None
    seen = 0

    while True:
        if pos >= len(data):
            raise ValueError("truncated DNS name")
        length = data[pos]
        if length == 0:
            pos += 1
            if next_offset is None:
                next_offset = pos
            break
        kind = length & 0xC0
        if kind == 0xC0:
            if pos + 1 >= len(data):
                raise ValueError("truncated compression pointer")
            pointer = ((length & 0x3F) << 8) | data[pos + 1]
            if next_offset is None:
                next_offset = pos + 2
            pos = pointer
            seen += 1
            if seen > 64:
                raise ValueError("DNS compression loop")
            continue
        if kind != 0:
            raise ValueError(f"unsupported DNS label type: {length}")
        pos += 1
        if pos + length > len(data):
            raise ValueError("truncated DNS label")
        labels.append(data[pos : pos + length].decode("idna"))
        pos += length

    assert next_offset is not None
    return ".".join(labels) + ".", next_offset


def a_rdata(address: str) -> bytes:
    return socket.inet_aton(address)


def aaaa_rdata(address: str) -> bytes:
    return socket.inet_pton(socket.AF_INET6, address)


def ns_rdata(target: str) -> bytes:
    return encode_name(target)


def cname_rdata(target: str) -> bytes:
    return encode_name(target)


def soa_rdata(
    mname: str,
    rname: str,
    serial: int = 1,
    refresh: int = 3600,
    retry: int = 900,
    expire: int = 1209600,
    minimum: int = 300,
) -> bytes:
    return b"".join(
        [
            encode_name(mname),
            encode_name(rname),
            struct.pack(">IIIII", serial, refresh, retry, expire, minimum),
        ]
    )


@dataclass
class Question:
    name: str
    qtype: int = TYPE_A
    qclass: int = CLASS_IN

    def pack(self) -> bytes:
        return encode_name(self.name) + struct.pack(">HH", self.qtype, self.qclass)


@dataclass
class RR:
    name: str
    rtype: int
    rclass: int = CLASS_IN
    ttl: int = 300
    rdata: bytes = b""
    parsed: Any = None

    @classmethod
    def a(cls, name: str, address: str, ttl: int = 300) -> "RR":
        return cls(fqdn(name), TYPE_A, CLASS_IN, ttl, a_rdata(address), address)

    @classmethod
    def aaaa(cls, name: str, address: str, ttl: int = 300) -> "RR":
        return cls(fqdn(name), TYPE_AAAA, CLASS_IN, ttl, aaaa_rdata(address), address)

    @classmethod
    def cname(cls, name: str, target: str, ttl: int = 300) -> "RR":
        target = fqdn(target)
        return cls(fqdn(name), TYPE_CNAME, CLASS_IN, ttl, cname_rdata(target), target)

    @classmethod
    def ns(cls, name: str, target: str, ttl: int = 3600) -> "RR":
        target = fqdn(target)
        return cls(fqdn(name), TYPE_NS, CLASS_IN, ttl, ns_rdata(target), target)

    @classmethod
    def soa(
        cls,
        name: str,
        minimum: int = 300,
        ttl: int = 3600,
        mname: str = "ns1.simdns.lab.",
        rname: str = "dnsadmin.simdns.lab.",
        serial: int = 2026112701,
    ) -> "RR":
        raw = soa_rdata(mname, rname, serial, minimum=minimum)
        parsed = {
            "mname": fqdn(mname),
            "rname": fqdn(rname),
            "serial": serial,
            "minimum": minimum,
        }
        return cls(fqdn(name), TYPE_SOA, CLASS_IN, ttl, raw, parsed)

    def pack(self) -> bytes:
        return (
            encode_name(self.name)
            + struct.pack(">HHIH", self.rtype, self.rclass, max(0, int(self.ttl)), len(self.rdata))
            + self.rdata
        )

    @property
    def type_name(self) -> str:
        return TYPE_NAMES.get(self.rtype, str(self.rtype))

    def text(self) -> str:
        if self.parsed is not None and not isinstance(self.parsed, (dict,)):
            return str(self.parsed)
        if self.rtype == TYPE_A:
            return socket.inet_ntoa(self.rdata)
        if self.rtype == TYPE_AAAA:
            return socket.inet_ntop(socket.AF_INET6, self.rdata)
        if self.rtype in (TYPE_NS, TYPE_CNAME, TYPE_PTR):
            try:
                return decode_name(self.rdata, 0)[0]
            except Exception:
                return self.rdata.hex()
        if isinstance(self.parsed, dict):
            return f"SOA minimum={self.parsed.get('minimum')}"
        return self.rdata.hex()


@dataclass
class Message:
    msg_id: int = 0
    qr: int = 0
    opcode: int = 0
    aa: int = 0
    tc: int = 0
    rd: int = 1
    ra: int = 0
    rcode: int = 0
    questions: List[Question] = field(default_factory=list)
    answers: List[RR] = field(default_factory=list)
    authority: List[RR] = field(default_factory=list)
    additional: List[RR] = field(default_factory=list)

    @classmethod
    def query(cls, name: str, qtype: str | int = TYPE_A, rd: int = 1, msg_id: Optional[int] = None) -> "Message":
        qt = NAME_TYPES.get(qtype, qtype) if isinstance(qtype, str) else qtype
        return cls(
            msg_id=(next(_id_counter) % 65535) + 1 if msg_id is None else msg_id,
            qr=0,
            rd=rd,
            questions=[Question(fqdn(name), qt)],
        )

    @property
    def rcode_name(self) -> str:
        return RCODE_NAMES.get(self.rcode, str(self.rcode))

    def pack(self) -> bytes:
        header = struct.pack(
            ">HHHHHH",
            self.msg_id,
            self._flags(),
            len(self.questions),
            len(self.answers),
            len(self.authority),
            len(self.additional),
        )
        return header + b"".join(q.pack() for q in self.questions) + b"".join(
            rr.pack() for rr in (self.answers + self.authority + self.additional)
        )

    def _flags(self) -> int:
        return (
            ((self.qr & 1) << 15)
            | ((self.opcode & 15) << 11)
            | ((self.aa & 1) << 10)
            | ((self.tc & 1) << 9)
            | ((self.rd & 1) << 8)
            | ((self.ra & 1) << 7)
            | (self.rcode & 15)
        )

    @classmethod
    def unpack(cls, data: bytes) -> "Message":
        if len(data) < 12:
            raise ValueError("DNS message shorter than 12 bytes")
        msg_id, flags, qd, an, ns, ar = struct.unpack_from(">HHHHHH", data, 0)
        pos = 12
        msg = cls(
            msg_id=msg_id,
            qr=(flags >> 15) & 1,
            opcode=(flags >> 11) & 15,
            aa=(flags >> 10) & 1,
            tc=(flags >> 9) & 1,
            rd=(flags >> 8) & 1,
            ra=(flags >> 7) & 1,
            rcode=flags & 15,
        )
        for _ in range(qd):
            name, pos = decode_name(data, pos)
            qtype, qclass = struct.unpack_from(">HH", data, pos)
            pos += 4
            msg.questions.append(Question(name, qtype, qclass))

        for section_count, target in (
            (an, msg.answers),
            (ns, msg.authority),
            (ar, msg.additional),
        ):
            for _ in range(section_count):
                rr, pos = cls._unpack_rr(data, pos)
                target.append(rr)
        return msg

    @staticmethod
    def _unpack_rr(data: bytes, pos: int) -> Tuple[RR, int]:
        name, name_end = decode_name(data, pos)
        rtype, rclass, ttl, rdlen = struct.unpack_from(">HHIH", data, name_end)
        rdata_start = name_end + 10
        rdata = data[rdata_start : rdata_start + rdlen]
        if len(rdata) != rdlen:
            raise ValueError("truncated RR rdata")
        parsed: Any = None
        try:
            if rtype == TYPE_A and rdlen == 4:
                parsed = socket.inet_ntoa(rdata)
            elif rtype == TYPE_AAAA and rdlen == 16:
                parsed = socket.inet_ntop(socket.AF_INET6, rdata)
            elif rtype in (TYPE_CNAME, TYPE_NS, TYPE_PTR):
                parsed = decode_name(data, rdata_start)[0]
            elif rtype == TYPE_SOA:
                mname, p = decode_name(data, rdata_start)
                rname, p = decode_name(data, p)
                serial, refresh, retry, expire, minimum = struct.unpack_from(">IIIII", data, p)
                parsed = {
                    "mname": mname,
                    "rname": rname,
                    "serial": serial,
                    "refresh": refresh,
                    "retry": retry,
                    "expire": expire,
                    "minimum": minimum,
                }
        except Exception:
            parsed = None
        return RR(name, rtype, rclass, ttl, rdata, parsed), rdata_start + rdlen

    def first_question(self) -> Optional[Question]:
        return self.questions[0] if self.questions else None

    def clone_header_to(self, response: "Message") -> "Message":
        response.msg_id = self.msg_id
        response.questions = list(self.questions)
        response.rd = self.rd
        return response


def wire_roundtrip(message: Message) -> Message:
    """Pack and parse, exactly as a real byte-oriented transport would."""
    return Message.unpack(message.pack())


def brief_message(message: Message, include_hex: bool = False) -> Dict[str, Any]:
    q = message.first_question()
    out: Dict[str, Any] = {
        "id": message.msg_id,
        "qr": message.qr,
        "aa": message.aa,
        "rcode": message.rcode,
        "rcode_name": message.rcode_name,
        "qname": q.name if q else None,
        "qtype": TYPE_NAMES.get(q.qtype, q.qtype) if q else None,
        "answers": [
            {"name": rr.name, "type": rr.type_name, "ttl": rr.ttl, "data": rr.text()}
            for rr in message.answers
        ],
        "authority": [
            {"name": rr.name, "type": rr.type_name, "ttl": rr.ttl, "data": rr.text()}
            for rr in message.authority
        ],
        "additional": [
            {"name": rr.name, "type": rr.type_name, "ttl": rr.ttl, "data": rr.text()}
            for rr in message.additional[:4]
        ],
        "wire_bytes": len(message.pack()),
    }
    if include_hex:
        out["hex"] = message.pack().hex()
    return out
