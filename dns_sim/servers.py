"""Authoritative, root and TLD DNS endpoints."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional

from .model import Environment, Zone
from .net import ResolveContext
from .wire import RR, TYPE_A, TYPE_AAAA, TYPE_CNAME, Message, fqdn


class DnsEndpoint:
    id = "endpoint"
    address = "10.0.0.0"

    def handle_datagram(self, data: bytes, ctx: ResolveContext) -> Message:
        return self.handle_wire(Message.unpack(data), ctx)

    def handle_wire(self, message: Message, ctx: ResolveContext) -> Message:  # pragma: no cover
        raise NotImplementedError


@dataclass
class AuthorityEndpoint(DnsEndpoint):
    env: Environment
    id: str = "auth-main"
    address: str = "10.255.0.1"
    ns_name: str = "ns1.simdns.lab."

    def handle_wire(self, message: Message, ctx: ResolveContext) -> Message:
        q = message.first_question()
        resp = Message(msg_id=message.msg_id, qr=1, aa=1, rd=message.rd, ra=0)
        if q is None:
            resp.rcode = 1
            return resp
        resp.questions = list(message.questions)
        qtype_name = {TYPE_A: "A", TYPE_AAAA: "AAAA", TYPE_CNAME: "CNAME"}.get(q.qtype, "A")
        result = self.env.lookup(q.name, qtype_name)

        if result.kind == "answer":
            for rec in result.records:
                if rec.rtype.upper() == "A":
                    resp.answers.append(RR.a(rec.name, rec.value, rec.ttl))
                elif rec.rtype.upper() == "AAAA":
                    resp.answers.append(RR.aaaa(rec.name, rec.value, rec.ttl))
                elif rec.rtype.upper() == "CNAME":
                    resp.answers.append(RR.cname(rec.name, rec.value, rec.ttl))
            # If A query hits a CNAME, include the target A when present.
            if q.qtype == TYPE_A:
                for rr in list(resp.answers):
                    if rr.rtype == TYPE_CNAME and isinstance(rr.parsed, str):
                        target_result = self.env.lookup(rr.parsed, "A")
                        if target_result.kind == "answer":
                            for rec in target_result.records:
                                resp.answers.append(RR.a(rec.name, rec.value, rec.ttl))
            return resp

        zone = result.zone
        if zone is not None:
            neg = zone.negative_ttl
            soa_ttl = zone.soa_ttl if zone.explicit_negative_ttl is None else max(zone.soa_ttl, neg)
            resp.authority.append(
                RR.soa(
                    zone.name,
                    minimum=zone.minimum if zone.explicit_negative_ttl is None else neg,
                    ttl=soa_ttl,
                    mname=zone.mname,
                    rname=zone.rname,
                    serial=zone.serial,
                )
            )
        if result.kind == "nxdomain":
            resp.rcode = 3
        elif result.kind == "nodata":
            resp.rcode = 0
        else:
            resp.rcode = 5
        return resp


class RootEndpoint(DnsEndpoint):
    id = "root"
    address = "10.255.255.1"

    def __init__(self, tld_addresses: Dict[str, tuple]) -> None:
        # tld -> (ns_name, address)
        self.tld_addresses = {fqdn(k): v for k, v in tld_addresses.items()}

    def handle_wire(self, message: Message, ctx: ResolveContext) -> Message:
        q = message.first_question()
        resp = Message(msg_id=message.msg_id, qr=1, aa=0, rd=message.rd, ra=0)
        resp.questions = list(message.questions)
        if q is None:
            resp.rcode = 1
            return resp
        labels = q.name.rstrip(".").split(".")
        tld = (labels[-1] + ".") if labels and labels[-1] else "."
        if tld not in self.tld_addresses:
            resp.rcode = 3
            return resp
        ns_name, addr = self.tld_addresses[tld]
        resp.authority.append(RR.ns(tld, ns_name, 86400))
        resp.additional.append(RR.a(ns_name, addr, 86400))
        return resp


class TldEndpoint(DnsEndpoint):
    def __init__(self, tld: str, env: Environment, auth_ns: str, auth_address: str, index: int = 0) -> None:
        self.tld = fqdn(tld)
        self.env = env
        self.auth_ns = fqdn(auth_ns)
        self.auth_address = auth_address
        self.id = f"tld-{self.tld.rstrip('.')}"
        self.address = f"10.255.254.{10 + index}"

    def handle_wire(self, message: Message, ctx: ResolveContext) -> Message:
        q = message.first_question()
        resp = Message(msg_id=message.msg_id, qr=1, aa=0, rd=message.rd, ra=0)
        resp.questions = list(message.questions)
        if q is None:
            resp.rcode = 1
            return resp
        zone = self.env.zone_for(q.name)
        if zone is None or not zone.name.endswith("." + self.tld) and zone.name != self.tld:
            resp.rcode = 3
            return resp
        resp.authority.append(RR.ns(zone.name, self.auth_ns, 86400))
        resp.additional.append(RR.a(self.auth_ns, self.auth_address, 86400))
        return resp
