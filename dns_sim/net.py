"""In-process but byte-faithful DNS packet transport."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from .wire import Message, brief_message, wire_roundtrip


@dataclass
class ResolveContext:
    now: int
    path_id: str = ""
    sim: Any = None
    bus: Optional["WireBus"] = None
    trace: List[Dict[str, Any]] = field(default_factory=list)
    wire_count: int = 0
    wire_bytes: int = 0
    background: bool = False

    def trace_event(self, **event: Any) -> None:
        event.setdefault("time", self.now)
        event.setdefault("path_id", self.path_id)
        self.trace.append(event)

    def schedule_background_refresh(self, node: Any, qname: str, qtype: int, delay: int, entry: Any) -> None:
        if self.sim is not None:
            self.sim.schedule_background_refresh(node, qname, qtype, max(0, int(delay)), entry)


class WireBus:
    """Packs each query/response to DNS wire bytes, then unpacks at the peer.

    A real UDP adapter lives in ``udplink.py``; the deterministic simulator uses
    this bus so runs are reproducible and do not depend on wall-clock sockets.
    """

    def __init__(self, address_book: Optional[Dict[str, Any]] = None, record_packets: bool = False) -> None:
        self.address_book = address_book or {}
        self.record_packets = record_packets
        self.exchanges: List[Dict[str, Any]] = []

    def endpoint_for_address(self, address: str) -> Any:
        if address not in self.address_book:
            raise KeyError(f"no simulated DNS endpoint at {address}")
        return self.address_book[address]

    def exchange(
        self,
        request: Message,
        *,
        sender_id: str,
        receiver: Any,
        ctx: ResolveContext,
        address: Optional[str] = None,
    ) -> Message:
        request_raw = request.pack()
        # The sender hands raw RFC-wire bytes to the transport. The receiving
        # endpoint itself parses those bytes; this separate parse is only for
        # transport records/assertions.
        wire_request = Message.unpack(request_raw)
        ctx.wire_count += 2
        ctx.wire_bytes += len(request_raw)

        if hasattr(receiver, "handle_datagram"):
            response = receiver.handle_datagram(request_raw, ctx)
        else:
            response = receiver.handle_wire(Message.unpack(request_raw), ctx)
        response_raw = response.pack()
        wire_response = Message.unpack(response_raw)
        ctx.wire_bytes += len(response_raw)

        record = {
            "time": ctx.now,
            "path_id": ctx.path_id,
            "sender": sender_id,
            "receiver": getattr(receiver, "id", str(receiver)),
            "address": address or getattr(receiver, "address", None),
            "request": brief_message(wire_request),
            "response": brief_message(wire_response),
            "request_hex": request_raw.hex() if self.record_packets else None,
            "response_hex": response_raw.hex() if self.record_packets else None,
        }
        self.exchanges.append(record)
        if self.record_packets and len(self.exchanges) > 5000:
            # UI packet inspection only needs recent detail.
            self.exchanges = self.exchanges[-5000:]
        return wire_response

    def exchange_address(
        self, request: Message, *, sender_id: str, address: str, ctx: ResolveContext
    ) -> Message:
        endpoint = self.endpoint_for_address(address)
        return self.exchange(request, sender_id=sender_id, receiver=endpoint, ctx=ctx, address=address)


def self_test_roundtrip() -> bool:
    msg = Message.query("www.example.test", "A")
    rt = wire_roundtrip(msg)
    return rt.first_question() is not None and rt.first_question().name == "www.example.test."
