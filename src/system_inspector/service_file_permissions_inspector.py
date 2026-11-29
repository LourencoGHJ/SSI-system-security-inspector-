"""Inspect permissions on Windows service executable files."""

import ntpath
from typing import Any

from system_inspector.permission_analyzer import analyze_filesystem_acl
from system_inspector.permissions_inspector import get_paths_permissions
from system_inspector.service_path_parser import get_service_executable_path


def inspect_service_file_permissions(
    services: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Inspect executable ACLs using one bounded collection batch."""
    results: list[dict[str, Any] | None] = [None] * len(services)
    paths_by_key: dict[str, str] = {}
    service_paths: dict[int, tuple[str, str]] = {}

    for index, service in enumerate(services):
        binary_path = service.get("binary_path")
        executable_path = get_service_executable_path(binary_path)
        base_result = {
            "service_name": service.get("name"),
            "display_name": service.get("display_name"),
            "binary_path": binary_path,
            "executable_path": executable_path,
            "effective_access_confirmed": False,
        }

        if executable_path is None:
            base_result.update(
                {
                    "status": "inconclusive",
                    "reason": (
                        "Service executable path is ambiguous or unsupported."
                    ),
                    "analysis": None,
                    "acl_owner": None,
                }
            )
            results[index] = base_result
            continue

        cache_key = ntpath.normcase(ntpath.normpath(executable_path))
        paths_by_key.setdefault(cache_key, executable_path)
        service_paths[index] = (cache_key, executable_path)
        results[index] = base_result

    collected: dict[str, dict[str, Any]] = {}
    if paths_by_key:
        try:
            collected = get_paths_permissions(list(paths_by_key.values()))
        except Exception as error:
            collected = {
                path: {
                    "path": path,
                    "status": "error",
                    "error": f"Unexpected ACL batch failure: {error}",
                }
                for path in paths_by_key.values()
            }

    acl_cache = {
        cache_key: collected.get(
            path,
            {
                "path": path,
                "status": "error",
                "error": "ACL batch collector returned no result.",
            },
        )
        for cache_key, path in paths_by_key.items()
    }

    for index, (cache_key, _) in service_paths.items():
        result = results[index]
        if result is None:
            continue

        acl_data = acl_cache[cache_key]
        analysis = analyze_filesystem_acl(acl_data, object_type="file")
        result.update(
            {
                "status": analysis["status"],
                "acl_owner": (
                    acl_data.get("owner")
                    if isinstance(acl_data, dict)
                    else None
                ),
                "analysis": analysis,
            }
        )

        if not isinstance(acl_data, dict):
            result["reason"] = "File ACL data is invalid."
        elif acl_data.get("status") != "success":
            result["reason"] = acl_data.get(
                "error",
                "File ACL collection failed.",
            )
        elif analysis["status"] != "success":
            result["reason"] = analysis.get(
                "reason",
                "File ACL analysis was inconclusive.",
            )

    return [result for result in results if result is not None]
