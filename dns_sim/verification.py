"""Batch verification: every prepared change is run and prediction-compared."""
from __future__ import annotations

import threading
import time
from typing import Any, Callable, Dict, Optional

from .predictor import compare_predictions, predict_scenario
from .net import self_test_roundtrip
from .scenarios import SCENARIOS
from .seed import build_environment, environment_stats
from .simulator import run_scenario

_LOCK = threading.Lock()
_STATUS: Dict[str, Any] = {
    "status": "idle",
    "completed": 0,
    "total": len(SCENARIOS),
    "started_at": None,
    "finished_at": None,
    "report": None,
    "error": None,
}


def verify_all(progress: Optional[Callable[[int, int, str], None]] = None) -> Dict[str, Any]:
    started = time.time()
    rows = []
    perfect_count = 0
    for i, scenario in enumerate(SCENARIOS, start=1):
        actual = run_scenario(scenario)
        predicted = predict_scenario(scenario)
        comparison = compare_predictions(actual, predicted)
        if comparison["perfect"]:
            perfect_count += 1
        affected_paths = 0
        worst_recovery = None
        nxdomain = 0
        for pid, p in actual["paths"].items():
            if p["dns"]["affected"]:
                affected_paths += 1
            rec = p["dns"]["recovery"]
            if rec is not None:
                worst_recovery = rec if worst_recovery is None else max(worst_recovery, rec)
            nxdomain += sum(1 for o in p["observations"] if o["qname"] == scenario.target and o["rcode"] == 3)
        rows.append(
            {
                "scenario_id": scenario.id,
                "title": scenario.title,
                "category": scenario.category,
                "perfect": comparison["perfect"],
                "compared_queries": comparison["compared_queries"],
                "mismatch_count": comparison["mismatch_count"],
                "summary_mismatch_count": comparison["summary_mismatch_count"],
                "path_count": actual["path_count"],
                "affected_paths": affected_paths,
                "worst_path_id": actual["worst_path_id"],
                "worst_recovery": worst_recovery,
                "nxdomain_responses": nxdomain,
                "first_mismatches": comparison["mismatches"][:5],
            }
        )
        if progress:
            progress(i, len(SCENARIOS), scenario.id)

    return {
        "status": "done",
        "total": len(SCENARIOS),
        "perfect_count": perfect_count,
        "all_perfect": perfect_count == len(SCENARIOS),
        "elapsed_seconds": round(time.time() - started, 2),
        "wire_roundtrip_ok": self_test_roundtrip(),
        "environment": environment_stats(build_environment()),
        "rows": rows,
    }


def _background_run() -> None:
    try:
        report = verify_all(
            lambda done, total, sid: _STATUS.update(completed=done, current=sid)
        )
        with _LOCK:
            _STATUS.update(status="done", completed=len(SCENARIOS), finished_at=time.time(), report=report)
    except Exception as exc:  # pragma: no cover
        with _LOCK:
            _STATUS.update(status="error", error=f"{type(exc).__name__}: {exc}")


def start_background_verification() -> None:
    with _LOCK:
        if _STATUS["status"] in {"running", "done"}:
            return
        _STATUS.update(status="running", started_at=time.time(), error=None)
    thread = threading.Thread(target=_background_run, name="verify-all", daemon=True)
    thread.start()


def get_verification_status() -> Dict[str, Any]:
    with _LOCK:
        if _STATUS["status"] == "idle":
            # Do not auto-start on import; web main calls start explicitly.
            return dict(_STATUS)
        status = dict(_STATUS)
        if status.get("report"):
            # Report can be large but is needed by the batch page.
            pass
        return status
