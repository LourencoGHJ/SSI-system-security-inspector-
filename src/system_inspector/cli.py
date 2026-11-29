"""Command-line interface for System Security Inspector."""

import argparse
from pathlib import Path

from system_inspector.report_generator import generate_report


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ssi",
        description="Read-only system security inspection tool.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    scan_command = commands.add_parser(
        "scan",
        help="Inspect the local system and save a JSON report.",
    )
    scan_command.add_argument(
        "--output",
        type=Path,
        default=Path("reports/security-report.json"),
        help="Path where the JSON report will be saved.",
    )

    dashboard_command = commands.add_parser(
        "dashboard",
        help="Start the local web dashboard.",
    )
    dashboard_command.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Local HTTP port (default: 8765).",
    )
    dashboard_command.add_argument(
        "--interval",
        type=int,
        default=60,
        help="Wait time after each completed scan before the next automatic scan (minimum: 15 seconds).",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = create_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        try:
            report = generate_report(args.output)
        except OSError as error:
            print(f"Scan failed: {error}")
            return 1

        print("System inspection completed.")
        print(f"Hostname: {report['system']['hostname']}")
        print(f"Processes: {len(report['processes'])}")
        print(f"TCP listening ports: {len(report['listening_ports'])}")
        print(f"UDP bound endpoints: {len(report.get('udp_endpoints', []))}")
        firewall = report.get("firewall", {})
        print(
            "Firewall evidence: "
            f"{len(firewall.get('profiles', []))} profiles, "
            f"{len(firewall.get('inbound_allow_rules', []))} inbound allow rules"
        )
        print(f"Security findings: {len(report.get('security_findings', []))}")
        path_assessments = report.get("service_path_assessments", [])
        path_assessments = (
            path_assessments if isinstance(path_assessments, list) else []
        )
        potential_paths = sum(
            1 for item in path_assessments
            if isinstance(item, dict)
            and item.get("status") == "exploitability_potential"
        )
        not_observed_paths = sum(
            1 for item in path_assessments
            if isinstance(item, dict)
            and item.get("status") == "exploitability_not_observed"
        )
        inconclusive_paths = sum(
            1 for item in path_assessments
            if isinstance(item, dict) and item.get("status") == "inconclusive"
        )
        print(
            "Unquoted service path assessment: "
            f"{len(path_assessments)} checked, {potential_paths} potential, "
            f"{not_observed_paths} not observed, "
            f"{inconclusive_paths} inconclusive"
        )
        statuses = report.get("collection_status", {})
        errors = sum(
            1 for value in statuses.values()
            if isinstance(value, dict) and value.get("status") == "error"
        )
        skipped = sum(
            1 for value in statuses.values()
            if isinstance(value, dict) and value.get("status") == "skipped"
        )
        partial = sum(
            1 for value in statuses.values()
            if isinstance(value, dict) and value.get("partial") is True
        )
        acl_inconclusive = sum(
            1
            for section in (
                report.get("service_directory_permissions", []),
                report.get("service_file_permissions", []),
            )
            if isinstance(section, list)
            for item in section
            if isinstance(item, dict) and item.get("status") != "success"
        )
        print(
            f"Collection status: {errors} errors, {skipped} skipped, "
            f"{partial} partial, {acl_inconclusive} inconclusive ACL items"
        )
        print(f"Report: {args.output.resolve()}")
        return 0

    if args.command == "dashboard":
        if not 1 <= args.port <= 65535:
            parser.error("--port must be between 1 and 65535.")
        if args.interval < 15:
            parser.error("--interval must be at least 15 seconds.")

        from system_inspector.dashboard import run_dashboard

        try:
            run_dashboard(
                port=args.port,
                interval_seconds=args.interval,
            )
        except OSError as error:
            print(f"Dashboard failed: {error}")
            return 1
        return 0

    return 2
