"""Command-line interface for NetChangeGuard."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from typing import Any
from .analysis import analyze_change
from .parser import load_config_directory
from .trace import trace_packet
from .validation import issue_summary, validate_configurations


def _read_json(path: str | None) -> dict[str, Any] | None:
    if not path:
        return None
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _print(data: Any, as_json: bool) -> None:
    if as_json:
        print(json.dumps(data, indent=2, sort_keys=True))
    elif "issues" in data:
        summary = data["summary"]
        print(f"Validation: {'PASS' if summary['pass'] else 'FAIL'} | errors={summary['by_severity']['ERROR']} warnings={summary['by_severity']['WARNING']} info={summary['by_severity']['INFO']}")
        for issue in data["issues"]:
            location = "/".join(x for x in (issue.get("device"), issue.get("interface")) if x)
            print(f"[{issue['severity']}] {issue['code']} {location}: {issue['message']}")
            if issue.get("remediation"):
                print(f"  remediation: {issue['remediation']}")
    elif "risk_score" in data:
        print(f"Risk: {data['risk_level']} ({data['risk_score']}/100) | changes={data['change_count']}")
        print(data["deployment_recommendation"])
        for change in data["changes"]:
            print(f"[{change['impact']}] {change['device']} {change['object']} {change.get('name','')} {change['field']}: {change.get('before')} -> {change.get('after')}")
        print("Recommended tests: " + ", ".join(data["recommended_test_plan"]))
    else:
        print(f"Packet trace: {data['status']} | hops={data['hop_count']} | {data['reason']}")
        for hop in data["hops"]:
            print("  " + json.dumps(hop, sort_keys=True))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netchangeguard", description="Offline network configuration and change validation.")
    sub = parser.add_subparsers(dest="command", required=True)
    validate = sub.add_parser("validate", help="validate device configs and topology")
    validate.add_argument("--configs", required=True)
    validate.add_argument("--topology")
    validate.add_argument("--json", action="store_true")
    diff = sub.add_parser("diff", help="analyse before/after configuration risk")
    diff.add_argument("--before", required=True)
    diff.add_argument("--after", required=True)
    diff.add_argument("--json", action="store_true")
    trace = sub.add_parser("trace", help="simulate an IPv4 packet through routes and ACLs")
    trace.add_argument("--configs", required=True)
    trace.add_argument("--topology", required=True)
    trace.add_argument("--source-device", required=True)
    trace.add_argument("--source-ip", required=True)
    trace.add_argument("--destination-ip", required=True)
    trace.add_argument("--protocol", choices=["tcp", "udp", "icmp", "ip"], default="tcp")
    trace.add_argument("--destination-port", type=int)
    trace.add_argument("--json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "validate":
            devices = load_config_directory(args.configs)
            issues = validate_configurations(devices, _read_json(args.topology))
            result = {"summary": issue_summary(issues),
                      "devices": {k: v.to_dict() for k, v in devices.items()},
                      "issues": [item.to_dict() for item in issues]}
            _print(result, args.json)
            return 0 if result["summary"]["pass"] else 2
        if args.command == "diff":
            result = analyze_change(load_config_directory(args.before), load_config_directory(args.after))
            _print(result, args.json)
            return 0
        devices = load_config_directory(args.configs)
        result = trace_packet(devices, _read_json(args.topology), args.source_device, args.source_ip,
                              args.destination_ip, args.protocol, args.destination_port)
        _print(result, args.json)
        return 0 if result["delivered"] else 3
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
