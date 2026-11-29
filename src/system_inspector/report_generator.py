"""Collect system evidence and build a normalized security report."""

import json
import platform
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from system_inspector import (
    firewall_inspector,
    network_inspector,
    process_inspector,
    security_analyzer,
    service_file_permissions_inspector,
    service_inspector,
    service_path_assessment_inspector,
    service_permissions_inspector,
    system_info,
)


def _collect_component(
    name: str,
    collector: Callable[[], Any],
    fallback: Any,
    status: dict[str, dict[str, Any]],
) -> Any:
    """Collect one source without aborting the rest of the inspection."""
    try:
        result = collector()
        if not isinstance(result, type(fallback)):
            raise TypeError(
                f"{name} collector returned {type(result).__name__}; "
                f"expected {type(fallback).__name__}."
            )
    except Exception as error:
        status[name] = {
            "status": "error",
            "error_type": type(error).__name__,
            "message": str(error),
        }
        return fallback

    status[name] = {"status": "success"}
    return result


def _collect_inventory_component(
    name: str,
    collector: Callable[[], tuple[list[Any], int]],
    status: dict[str, dict[str, Any]],
) -> list[Any]:
    """Collect an inventory while preserving per-item omissions explicitly."""
    try:
        result, skipped_items = collector()
        if not isinstance(result, list):
            raise TypeError(
                f"{name} collector returned {type(result).__name__}; "
                "expected list."
            )
        if (
            isinstance(skipped_items, bool)
            or not isinstance(skipped_items, int)
            or skipped_items < 0
        ):
            raise TypeError(f"{name} collector returned an invalid skipped count.")
    except Exception as error:
        status[name] = {
            "status": "error",
            "error_type": type(error).__name__,
            "message": str(error),
        }
        return []

    component_status: dict[str, Any] = {"status": "success"}
    if skipped_items:
        component_status.update({
            "partial": True,
            "skipped_items": skipped_items,
            "message": (
                f"{skipped_items} item(s) were inaccessible or changed "
                "during collection; this inventory is partial."
            ),
        })
    status[name] = component_status
    return result


def _mark_partial_from_dependency(
    name: str,
    dependency_name: str,
    status: dict[str, dict[str, Any]],
) -> None:
    """Propagate an incomplete inventory to analyses based on that inventory."""
    dependency = status.get(dependency_name, {})
    component = status.get(name, {})
    if (
        dependency.get("partial") is not True
        or component.get("status") != "success"
    ):
        return

    skipped_items = dependency.get("skipped_items", 0)
    component.update({
        "partial": True,
        "skipped_items": skipped_items,
        "message": (
            f"Analysis covers only the available {dependency_name} inventory; "
            f"{skipped_items} item(s) were omitted during collection."
        ),
    })


def _mark_unsupported(
    name: str,
    reason: str,
    status: dict[str, dict[str, Any]],
) -> None:
    status[name] = {"status": "unsupported", "reason": reason}


def _mark_skipped(
    name: str,
    reason: str,
    status: dict[str, dict[str, Any]],
) -> None:
    status[name] = {"status": "skipped", "reason": reason}


def collect_report() -> dict[str, Any]:
    """Collect a read-only snapshot and return it without writing to disk.

    Collection errors are recorded per component so one unavailable source
    does not silently turn the entire snapshot into an empty or failed report.
    """
    is_windows = platform.system() == "Windows"
    collection_status: dict[str, dict[str, Any]] = {}

    system = _collect_component(
        "system",
        system_info.get_system_info,
        {
            "hostname": "Unknown",
            "operating_system": platform.system() or "Unknown",
            "os_release": "Unknown",
            "architecture": "Unknown",
            "python_version": "Unknown",
        },
        collection_status,
    )
    processes = _collect_inventory_component(
        "processes",
        process_inspector.collect_running_processes,
        collection_status,
    )
    listening_ports = _collect_component(
        "listening_ports",
        network_inspector.get_listening_ports,
        [],
        collection_status,
    )
    udp_endpoints = _collect_component(
        "udp_endpoints",
        network_inspector.get_udp_endpoints,
        [],
        collection_status,
    )

    firewall: dict[str, Any] = {
        "profiles": [],
        "network_profiles": [],
        "inbound_allow_rules": [],
        "rule_correlation": {
            "status": "unavailable",
            "message": "Windows Firewall evidence has not been collected.",
        },
    }

    services: list[dict[str, Any]] = []
    directory_permissions: list[dict[str, Any]] = []
    file_permissions: list[dict[str, Any]] = []
    service_path_assessments: list[dict[str, Any]] = []

    if is_windows:
        firewall = _collect_component(
            "firewall",
            firewall_inspector.get_firewall_snapshot,
            firewall,
            collection_status,
        )
        services = _collect_inventory_component(
            "services",
            service_inspector.collect_windows_services,
            collection_status,
        )

        if collection_status["services"]["status"] == "success":
            directory_permissions = _collect_component(
                "service_directory_permissions",
                lambda: service_permissions_inspector.inspect_service_permissions(
                    services
                ),
                [],
                collection_status,
            )
            file_permissions = _collect_component(
                "service_file_permissions",
                lambda: service_file_permissions_inspector.inspect_service_file_permissions(
                    services
                ),
                [],
                collection_status,
            )
            _mark_partial_from_dependency(
                "service_directory_permissions",
                "services",
                collection_status,
            )
            _mark_partial_from_dependency(
                "service_file_permissions",
                "services",
                collection_status,
            )
            service_path_assessments = _collect_component(
                "service_path_assessments",
                lambda: service_path_assessment_inspector.inspect_unquoted_service_paths(
                    services
                ),
                [],
                collection_status,
            )
            _mark_partial_from_dependency(
                "service_path_assessments",
                "services",
                collection_status,
            )
        else:
            reason = "Skipped because Windows service enumeration failed."
            _mark_skipped(
                "service_directory_permissions",
                reason,
                collection_status,
            )
            _mark_skipped(
                "service_file_permissions",
                reason,
                collection_status,
            )
            _mark_skipped(
                "service_path_assessments",
                reason,
                collection_status,
            )
    else:
        _mark_unsupported(
            "firewall",
            "Windows Firewall inspection is only available on Windows.",
            collection_status,
        )
        _mark_unsupported(
            "services",
            "Windows service inspection is only available on Windows.",
            collection_status,
        )
        _mark_unsupported(
            "service_directory_permissions",
            "Windows filesystem ACL inspection is only available on Windows.",
            collection_status,
        )
        _mark_unsupported(
            "service_file_permissions",
            "Windows filesystem ACL inspection is only available on Windows.",
            collection_status,
        )
        _mark_unsupported(
            "service_path_assessments",
            "Unquoted service path assessment requires Windows filesystem ACL inspection.",
            collection_status,
        )

    findings: list[dict[str, Any]] = []
    if collection_status["listening_ports"]["status"] == "success":
        port_findings = _collect_component(
            "ssi_001_detection",
            lambda: security_analyzer.analyze_listening_ports(listening_ports),
            [],
            collection_status,
        )
        findings.extend(port_findings)
    else:
        _mark_skipped(
            "ssi_001_detection",
            "Skipped because listening-port collection failed.",
            collection_status,
        )

    if is_windows and collection_status.get("services", {}).get("status") == "success":
        service_findings = _collect_component(
            "ssi_002_detection",
            lambda: security_analyzer.analyze_unquoted_service_paths(services),
            [],
            collection_status,
        )
        assessment_by_service = {
            item.get("service_name"): item
            for item in service_path_assessments
            if isinstance(item, dict) and item.get("service_name")
        }
        for finding in service_findings:
            evidence = finding.get("evidence")
            if not isinstance(evidence, dict):
                continue
            assessment = assessment_by_service.get(evidence.get("service_name"))
            if assessment is None:
                continue
            evidence["path_assessment_status"] = assessment.get("status")
            evidence["candidate_paths_count"] = assessment.get(
                "candidate_count",
                0,
            )
            evidence["path_assessment_reason"] = assessment.get("reason")
        findings.extend(service_findings)
        _mark_partial_from_dependency(
            "ssi_002_detection",
            "services",
            collection_status,
        )
    elif not is_windows:
        _mark_unsupported(
            "ssi_002_detection",
            "Windows service-path analysis is not available on this platform.",
            collection_status,
        )
    else:
        _mark_skipped(
            "ssi_002_detection",
            "Skipped because Windows service enumeration failed.",
            collection_status,
        )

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
        "ssi_002_path_assessment": {
            "supported": is_windows,
            "reason": None if is_windows else "Windows ACL inspection is required.",
        },
        "windows_firewall_inspection": {
            "supported": is_windows,
            "reason": None if is_windows else "Windows Firewall inspection is required.",
        },
    }

    return {
        "schema_version": 3,
        "generated_at": datetime.now(UTC).isoformat(),
        "platform_support": platform_support,
        "collection_status": collection_status,
        "system": system,
        "processes": processes,
        "listening_ports": listening_ports,
        "udp_endpoints": udp_endpoints,
        "firewall": firewall,
        "services": services,
        "service_directory_permissions": directory_permissions,
        "service_file_permissions": file_permissions,
        "service_path_assessments": service_path_assessments,
        "security_findings": findings,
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
