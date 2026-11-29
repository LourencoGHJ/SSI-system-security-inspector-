"""Collect system evidence and build a normalized security report."""

import json
import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from system_inspector import network_inspector
from system_inspector import process_inspector
from system_inspector import security_analyzer
from system_inspector import service_file_permissions_inspector
from system_inspector import service_inspector
from system_inspector import service_permissions_inspector
from system_inspector import system_info


def collect_report() -> dict[str, Any]:
    """Collect a read-only snapshot and return it without writing to disk."""
    is_windows = platform.system() == "Windows"

    listening_ports = network_inspector.get_listening_ports()
    processes = process_inspector.get_running_processes()
    services = service_inspector.get_windows_services() if is_windows else []

    if is_windows:
        directory_permissions = (
            service_permissions_inspector.inspect_service_permissions(services)
        )
        file_permissions = (
            service_file_permissions_inspector.inspect_service_file_permissions(
                services
            )
        )
        service_findings = security_analyzer.analyze_unquoted_service_paths(
            services
        )
    else:
        directory_permissions = []
        file_permissions = []
        service_findings = []

    platform_support = {
        "windows_services": {
            "supported": is_windows,
            "reason": None if is_windows else "Windows-only functionality.",
        },
        "ssi_002_unquoted_service_paths": {
            "supported": is_windows,
            "reason": None if is_windows else "Requires Windows service data.",
        },
        "ssi_003_service_directory_permissions": {
            "supported": is_windows,
            "reason": None if is_windows else "Windows ACL inspection is required.",
        },
        "ssi_004_service_file_permissions": {
            "supported": is_windows,
            "reason": None if is_windows else "Windows ACL inspection is required.",
        },
    }

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "platform_support": platform_support,
        "system": system_info.get_system_info(),
        "processes": processes,
        "listening_ports": listening_ports,
        "services": services,
        "service_directory_permissions": directory_permissions,
        "service_file_permissions": file_permissions,
        "security_findings": (
            security_analyzer.analyze_listening_ports(listening_ports)
            + service_findings
        ),
    }


def generate_report(output_path: str | Path) -> dict[str, Any]:
    """Collect a snapshot, save it as JSON, and return the report."""
    report = collect_report()
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(report, indent=4, ensure_ascii=False),
        encoding="utf-8",
    )
    return report
