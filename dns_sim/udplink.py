"""Optional real UDP loopback transport proof for the DNS wire codec."""
from __future__ import annotations

import socketserver
import socket
import threading
import time
from typing import Any, Tuple

from .net import ResolveContext
from .seed import build_environment
from .servers import AuthorityEndpoint
from .wire import Message, brief_message


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data, sock = self.request
        endpoint = self.server.endpoint  # type: ignore[attr-defined]
        try:
            ctx = ResolveContext(now=int(time.time()), path_id="udp-loopback")
            response = endpoint.handle_datagram(data, ctx)
            out = response.pack()
        except Exception as exc:
            err = Message(qr=1, rcode=2)
            out = err.pack()
            self.server.last_error = repr(exc)  # type: ignore[attr-defined]
        sock.sendto(out, self.client_address)


class UdpServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True

    def __init__(self, addr: Tuple[str, int], endpoint: Any) -> None:
        super().__init__(addr, _Handler)
        self.endpoint = endpoint
        self.last_error = None


def udp_query(host: str, port: int, message: Message, timeout: float = 2.0) -> Message:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(message.pack(), (host, port))
        data, _ = sock.recvfrom(65535)
        return Message.unpack(data)


def loopback_self_check() -> dict:
    env = build_environment()
    endpoint = AuthorityEndpoint(env)
    server = UdpServer(("127.0.0.1", 0), endpoint)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    try:
        q1 = Message.query("www.apexdemo.cn", "A")
        raw_len = len(q1.pack())
        r1 = udp_query(host, port, q1)
        q2 = Message.query("definitely-missing.apexdemo.cn", "A")
        r2 = udp_query(host, port, q2)
        return {
            "ok": r1.rcode == 0 and bool(r1.answers) and r2.rcode == 3,
            "server": f"udp://{host}:{port}",
            "query_bytes": raw_len,
            "success_response": brief_message(r1),
            "nxdomain_response": brief_message(r2),
        }
    finally:
        server.shutdown()
        server.server_close()
