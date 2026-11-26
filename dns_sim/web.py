"""Standard-library HTTP API and static visualization server."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict
from urllib.parse import parse_qs, urlparse

from .inference import infer_from_records, sample_failure_records
from .playbooks import build_and_verify_safe_plan, compute_safe_lead, simulate_remediation
from .predictor import compare_predictions, predict_scenario
from .scenarios import SCENARIOS, SCENARIO_BY_ID
from .seed import build_environment, environment_stats
from .simulator import PathSimulator
from .topology import PATH_SPECS, path_catalog, policy_catalog
from .udplink import loopback_self_check
from .verification import get_verification_status, start_background_verification

WEB_DIR = Path(__file__).parent / "web"
_REPORT_LOCK = threading.Lock()
_REPORT_CACHE: Dict[str, Dict[str, Any]] = {}


def scenario_brief(s: Any) -> Dict[str, Any]:
    d = s.to_dict()
    d.pop("ops", None)
    d["op_count"] = len(s.ops)
    d["ops"] = [op.to_dict() for op in s.ops]
    return d


def get_report(scenario_id: str) -> Dict[str, Any]:
    with _REPORT_LOCK:
        if scenario_id in _REPORT_CACHE:
            return _REPORT_CACHE[scenario_id]
    scenario = SCENARIO_BY_ID[scenario_id]
    from .simulator import run_scenario

    actual = run_scenario(scenario)
    # The table/timeline use blocker_level; full hop-by-hop actions are only
    # needed by the dedicated trace endpoint and otherwise make the payload
    # unnecessarily large.
    for path in actual["paths"].values():
        for obs in path.get("observations", []):
            obs.pop("actions", None)
    predicted = predict_scenario(scenario)
    comparison = compare_predictions(actual, predicted)
    actual["prediction"] = {
        "comparison": comparison,
        "paths": {
            pid: {"dns": p["dns"], "service": p["service"]}
            for pid, p in predicted["paths"].items()
        },
    }
    with _REPORT_LOCK:
        if len(_REPORT_CACHE) >= 6:
            _REPORT_CACHE.pop(next(iter(_REPORT_CACHE)))
        _REPORT_CACHE[scenario_id] = actual
    return actual


class Handler(BaseHTTPRequestHandler):
    server_version = "DNSSim/0.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        # Keep terminal output concise.
        pass

    def _json(self, obj: Any, status: int = 200) -> None:
        body = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _file(self, path: Path, content_type: str) -> None:
        try:
            body = path.read_bytes()
        except FileNotFoundError:
            self._json({"error": "not found"}, 404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", 0))
        if not length:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            return {}

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        try:
            if path == "/" or path == "/index.html":
                return self._file(WEB_DIR / "index.html", "text/html; charset=utf-8")
            if path == "/styles.css":
                return self._file(WEB_DIR / "styles.css", "text/css; charset=utf-8")
            if path == "/app.js":
                return self._file(WEB_DIR / "app.js", "application/javascript; charset=utf-8")
            if path == "/api/health":
                return self._json({"ok": True, "scenarios": len(SCENARIOS)})
            if path == "/api/environment":
                env = build_environment()
                return self._json(
                    {
                        "stats": environment_stats(env),
                        "zones": [z.to_dict() for z in env.zones.values()],
                    }
                )
            if path == "/api/paths":
                return self._json({"paths": path_catalog(), "policies": policy_catalog()})
            if path == "/api/scenarios":
                return self._json({"scenarios": [scenario_brief(s) for s in SCENARIOS]})
            if path.startswith("/api/scenarios/") and path.endswith("/report"):
                sid = path.split("/")[3]
                if sid not in SCENARIO_BY_ID:
                    return self._json({"error": "unknown scenario"}, 404)
                return self._json(get_report(sid))
            if path.startswith("/api/scenarios/") and path.endswith("/state"):
                parts = path.split("/")
                sid = parts[3]
                if sid not in SCENARIO_BY_ID:
                    return self._json({"error": "unknown scenario"}, 404)
                pid = qs.get("path", [PATH_SPECS[0].id])[0]
                at = int(qs.get("at", ["900"])[0])
                spec = next((s for s in PATH_SPECS if s.id == pid), PATH_SPECS[0])
                sim = PathSimulator(SCENARIO_BY_ID[sid], spec)
                run = sim.run(stop_at=at)
                return self._json(
                    {
                        "at": at,
                        "path_id": pid,
                        "caches": sim.cache_snapshot(at),
                        "observations": [o for o in run.dicts() if o["time"] <= at][-30:],
                        "purge_results": sim.purge_results,
                    }
                )
            if path.startswith("/api/scenarios/") and path.endswith("/trace"):
                parts = path.split("/")
                sid = parts[3]
                pid = qs.get("path", [PATH_SPECS[0].id])[0]
                at = qs.get("at", [None])[0]
                at_i = int(at) if at is not None else None
                spec = next((s for s in PATH_SPECS if s.id == pid), PATH_SPECS[0])
                sim = PathSimulator(SCENARIO_BY_ID[sid], spec)
                sim.run(stop_at=at_i, capture_all_traces=True)
                if at_i is not None:
                    exact = [e for e in sim.all_traces if e.get("time") == at_i]
                    traces = exact or [e for e in sim.all_traces if e.get("time", -10**18) <= at_i][-80:]
                else:
                    traces = sim.all_traces[-100:]
                return self._json({"path_id": pid, "at": at_i, "traces": traces[-100:]})
            if path == "/api/verify":
                return self._json(get_verification_status())
            if path == "/api/wire-check":
                return self._json(loopback_self_check())
            if path == "/api/safe-lead":
                target = qs.get("target", ["www.apexdemo.cn"])[0]
                return self._json(compute_safe_lead(target))
            self._json({"error": "not found", "path": path}, 404)
        except Exception as exc:
            self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        body = self._body()
        try:
            if path == "/api/verify/start":
                start_background_verification()
                return self._json(get_verification_status())
            if path == "/api/infer":
                sid = body.get("scenario_id", "chg-005-delete-add-45s")
                scenario = SCENARIO_BY_ID.get(sid)
                if scenario is None:
                    return self._json({"error": "unknown scenario"}, 404)
                records = body.get("records")
                if not records or body.get("use_sample"):
                    records = sample_failure_records(scenario, per_path=int(body.get("per_path", 4)))
                result = infer_from_records(scenario, records)
                result["sample_records"] = records if body.get("include_sample", True) else []
                return self._json(result)
            if path == "/api/safe-plan":
                return self._json(
                    build_and_verify_safe_plan(
                        target=body.get("target", "www.apexdemo.cn"),
                        new_value=body.get("new_value", "203.0.113.250"),
                        low_ttl=int(body.get("low_ttl", 30)),
                        low_negative=int(body.get("low_negative", 10)),
                    )
                )
            if path == "/api/remediate":
                sid = body.get("scenario_id", "chg-005-delete-add-45s")
                scenario = SCENARIO_BY_ID.get(sid)
                if scenario is None:
                    return self._json({"error": "unknown scenario"}, 404)
                purge_at = body.get("purge_at")
                return self._json(simulate_remediation(scenario, int(purge_at) if purge_at is not None else None))
            self._json({"error": "not found"}, 404)
        except Exception as exc:
            self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)


def main(host: str = "127.0.0.1", port: int = 8765) -> None:
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"DNS 模拟环境已启动: http://{host}:{port}")
    print("按 Ctrl+C 停止")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
