"""Command line interface."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict

from .inference import infer_from_records, sample_failure_records
from .playbooks import build_and_verify_safe_plan, compute_safe_lead, simulate_remediation
from .predictor import compare_predictions, predict_scenario
from .scenarios import SCENARIOS, SCENARIO_BY_ID
from .seed import build_environment, environment_stats
from .simulator import run_scenario
from .net import self_test_roundtrip
from .udplink import loopback_self_check
from .verification import verify_all
from .web import main as web_main


def cmd_list(_: argparse.Namespace) -> int:
    for s in SCENARIOS:
        print(f"{s.id:42s} {s.category:8s} {s.title}")
    print(f"\n共 {len(SCENARIOS)} 个剧本")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    scenario = SCENARIO_BY_ID[args.scenario_id]
    report = run_scenario(scenario)
    predicted = predict_scenario(scenario)
    comparison = compare_predictions(report, predicted)
    if args.json:
        report["prediction"] = {"comparison": comparison, "paths": predicted["paths"]}
        print(json.dumps(report, ensure_ascii=False, indent=2, default=str))
        return 0 if comparison["perfect"] else 2
    print(f"{scenario.id} · {scenario.title}")
    print(scenario.description)
    print(f"路径数: {report['path_count']}；逐查询预测一致: {comparison['perfect']} ({comparison['compared_queries']})")
    print(f"{'path':38s} {'first':>7s} {'predict':>7s} {'recovery':>9s} {'predict':>9s} {'failed':>6s}")
    pred_paths = predicted["paths"]
    for pid, p in report["paths"].items():
        d = p["dns"]
        pd = pred_paths[pid]["dns"]
        print(
            f"{pid:38s} {str(d['first_failure']):>7s} {str(pd['first_failure']):>7s} "
            f"{str(d['recovery']):>9s} {str(pd['recovery']):>9s} {d['failed_query_count']:>6d}"
        )
    return 0 if comparison["perfect"] else 2


def cmd_verify(args: argparse.Namespace) -> int:
    def progress(done: int, total: int, sid: str) -> None:
        print(f"[{done}/{total}] {sid}", file=sys.stderr)

    report = verify_all(progress if args.verbose else None)
    print(json.dumps({k: v for k, v in report.items() if k != "rows"}, ensure_ascii=False, indent=2))
    failed = [r for r in report["rows"] if not r["perfect"]]
    for r in failed:
        print("FAIL", r, file=sys.stderr)
    print(f"\n{report['perfect_count']}/{report['total']} scenarios prediction-perfect")
    return 0 if report["all_perfect"] else 2


def cmd_safe(args: argparse.Namespace) -> int:
    if args.verify:
        result = build_and_verify_safe_plan(args.target, args.new_value, args.low_ttl, args.low_negative)
    else:
        result = compute_safe_lead(args.target, args.low_ttl, args.low_negative)
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 0 if not args.verify or result["verification"]["zero_nxdomain"] else 3


def cmd_infer(args: argparse.Namespace) -> int:
    s = SCENARIO_BY_ID[args.scenario_id]
    records = sample_failure_records(s, args.per_path)
    result = infer_from_records(s, records)
    result["sample_records"] = records
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 0


def cmd_remediate(args: argparse.Namespace) -> int:
    s = SCENARIO_BY_ID[args.scenario_id]
    result = simulate_remediation(s, args.purge_at)
    # Full purge catalog is verbose in CLI; summaries are enough.
    result.pop("catalog", None)
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 0


def cmd_env(_: argparse.Namespace) -> int:
    print(json.dumps(environment_stats(build_environment()), ensure_ascii=False, indent=2))
    print("wire roundtrip:", self_test_roundtrip())
    return 0


def cmd_wire_udp(_: argparse.Namespace) -> int:
    print(json.dumps(loopback_self_check(), ensure_ascii=False, indent=2, default=str))
    return 0


def cmd_web(args: argparse.Namespace) -> int:
    web_main(args.host, args.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dns-sim", description="DNS negative caching simulator")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list").set_defaults(func=cmd_list)

    run = sub.add_parser("run", help="run one scenario")
    run.add_argument("scenario_id")
    run.add_argument("--json", action="store_true")
    run.set_defaults(func=cmd_run)

    verify = sub.add_parser("verify", help="run all scenarios and compare predictions")
    verify.add_argument("--verbose", action="store_true")
    verify.set_defaults(func=cmd_verify)

    safe = sub.add_parser("safe-plan")
    safe.add_argument("--target", default="www.apexdemo.cn")
    safe.add_argument("--new-value", default="203.0.113.250")
    safe.add_argument("--low-ttl", type=int, default=30)
    safe.add_argument("--low-negative", type=int, default=10)
    safe.add_argument("--verify", action="store_true")
    safe.set_defaults(func=cmd_safe)

    infer = sub.add_parser("infer")
    infer.add_argument("scenario_id", nargs="?", default="chg-005-delete-add-45s")
    infer.add_argument("--per-path", type=int, default=4)
    infer.set_defaults(func=cmd_infer)

    rem = sub.add_parser("remediate")
    rem.add_argument("scenario_id", nargs="?", default="chg-009-delete-add-180s")
    rem.add_argument("--purge-at", type=int, default=None)
    rem.set_defaults(func=cmd_remediate)

    sub.add_parser("env").set_defaults(func=cmd_env)
    sub.add_parser("wire-udp").set_defaults(func=cmd_wire_udp)

    web = sub.add_parser("web")
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=8765)
    web.set_defaults(func=cmd_web)
    return parser


def main(argv: Any = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
