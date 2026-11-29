"""Inspect permissions on directories used by Windows services."""

import ntpath
from typing import Any

from system_inspector.permission_analyzer import analyze_directory_acl
from system_inspector.permissions_inspector import get_paths_permissions
from system_inspector.service_path_parser import (
    get_service_executable_directory,
)


def inspect_service_permissions(
    services: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Inspect service directories using one bounded ACL collection batch."""
    results: list[dict[str, Any] | None] = [None] * len(services)
    paths_by_key: dict[str, str] = {}
    service_paths: dict[int, tuple[str, str]] = {}

    for index, service in enumerate(services):
        binary_path = service.get("binary_path")
        directory = get_service_executable_directory(binary_path)
        base_result = {
            "service_name": service.get("name"),
            "display_name": service.get("display_name"),
            "binary_path": binary_path,
            "directory": directory,
            "effective_access_confirmed": False,
        }

        if directory is None:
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

        cache_key = ntpath.normcase(ntpath.normpath(directory))
        paths_by_key.setdefault(cache_key, directory)
        service_paths[index] = (cache_key, directory)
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
        analysis = analyze_directory_acl(acl_data)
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
            result["reason"] = "Directory ACL data is invalid."
        elif acl_data.get("status") != "success":
            result["reason"] = acl_data.get(
                "error",
                "Directory ACL collection failed.",
            )
        elif analysis["status"] != "success":
            result["reason"] = analysis.get(
                "reason",
                "Directory ACL analysis was inconclusive.",
            )

    return [result for result in results if result is not None]
