"""Read-only risk assessment for unquoted Windows service executable paths."""

import ntpath
import re
from typing import Any

from system_inspector.permission_analyzer import (
    analyze_directory_acl_for_file_creation,
    analyze_filesystem_acl,
)
from system_inspector.permissions_inspector import get_paths_permissions

_EXECUTABLE_PATTERN = re.compile(
    r"^\s*(?P<executable>.+?\.exe)(?:\s+.*)?$",
    re.IGNORECASE,
)
_EXE_END_PATTERN = re.compile(r"\.exe(?=\s|$)", re.IGNORECASE)


def _path_key(path: str) -> str:
    return ntpath.normcase(ntpath.normpath(path))


def _is_supported_local_executable(path: str) -> bool:
    """Accept only simple, drive-rooted local .exe paths."""
    if not isinstance(path, str) or not path or "\x00" in path or "%" in path:
        return False
    if '"' in path or "'" in path:
        return False

    drive, tail = ntpath.splitdrive(path)
    if (
        len(drive) != 2
        or drive[1] != ":"
        or not drive[0].isalpha()
        or not tail.startswith(("\\", "/"))
        or not ntpath.isabs(path)
        or not path.lower().endswith(".exe")
    ):
        return False

    components = [
        component
        for component in re.split(r"[\\/]+", tail.lstrip("\\/"))
        if component
    ]
    return all(
        component not in {".", ".."} and ":" not in component
        for component in components
    )


def get_unquoted_executable_details(binary_path: str) -> dict[str, Any] | None:
    """Extract an unquoted executable and its whitespace-truncated candidates.

    The function does not resolve or execute any candidate. It rejects UNC,
    device-namespace, relative, environment-variable and traversal paths.
    """
    if not isinstance(binary_path, str):
        return None

    value = binary_path.strip()
    if not value or "\x00" in value or value.startswith(('"', "'")):
        return None

    match = _EXECUTABLE_PATTERN.match(value)
    if match is None:
        return None

    raw_executable_path = match.group("executable").strip()
    if not _is_supported_local_executable(raw_executable_path):
        return None
    executable_path = ntpath.normpath(raw_executable_path)

    candidates: list[str] = []
    seen: set[str] = set()
    for whitespace in re.finditer(r"\s+", match.group("executable")):
        prefix = match.group("executable")[:whitespace.start()].rstrip()
        candidate = ntpath.normpath(f"{prefix}.exe")
        if (
            not _is_supported_local_executable(candidate)
            or _path_key(candidate) == _path_key(executable_path)
        ):
            continue
        key = _path_key(candidate)
        if key not in seen:
            candidates.append(candidate)
            seen.add(key)

    if not candidates:
        return None

    return {
        "executable_path": executable_path,
        "candidate_paths": candidates,
    }


def _path_ancestors(directory: str) -> list[str]:
    """Return a directory followed by its parents, ending at its drive root."""
    current = ntpath.normpath(directory)
    ancestors: list[str] = []
    while current:
        ancestors.append(current)
        parent = ntpath.dirname(current)
        if parent == current:
            break
        current = parent
    return ancestors


def _analysis_state(analysis: Any) -> str:
    if not isinstance(analysis, dict) or analysis.get("status") != "success":
        return "inconclusive"
    if analysis.get("assessment") == "potential_write_permissions_detected":
        return "potential"
    if (
        analysis.get("assessment") == "inconclusive"
        or analysis.get("unresolved_aces", 0)
        or analysis.get("unresolved_write_aces")
    ):
        return "inconclusive"
    return "not_observed"


def _nearest_existing_directory(
    directory: str,
    acl_by_key: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Find and analyze the nearest existing directory without following links."""
    for ancestor in _path_ancestors(directory):
        acl_data = acl_by_key.get(_path_key(ancestor))
        if not isinstance(acl_data, dict):
            return {
                "status": "inconclusive",
                "nearest_existing_directory": None,
                "analysis": None,
                "reason": "No ACL result was returned for a directory ancestor.",
            }

        status = acl_data.get("status")
        if status == "not_found":
            continue
        if status != "success":
            return {
                "status": "inconclusive",
                "nearest_existing_directory": ancestor,
                "analysis": None,
                "reason": str(
                    acl_data.get("error")
                    or "Directory ACL collection was unsuccessful."
                ),
            }

        item_type = acl_data.get("item_type", "directory")
        if item_type == "file":
            return {
                "status": "blocked_by_file",
                "nearest_existing_directory": None,
                "analysis": None,
                "reason": (
                    "A path ancestor is a file, so the candidate cannot be "
                    "created beneath it."
                ),
            }
        if item_type != "directory":
            return {
                "status": "inconclusive",
                "nearest_existing_directory": ancestor,
                "analysis": None,
                "reason": "The filesystem object type is unknown.",
            }

        analysis = analyze_directory_acl_for_file_creation(acl_data)
        return {
            "status": "success",
            "nearest_existing_directory": ancestor,
            "analysis": analysis,
            "reason": analysis.get("reason"),
        }

    return {
        "status": "inconclusive",
        "nearest_existing_directory": None,
        "analysis": None,
        "reason": "No existing parent directory could be established.",
    }


def _assess_candidate(
    candidate_path: str,
    acl_by_key: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    file_data = acl_by_key.get(_path_key(candidate_path))
    file_analysis = None
    exists: bool | None = None
    file_state = "inconclusive"
    object_type = None

    if isinstance(file_data, dict):
        if file_data.get("status") == "not_found":
            exists = False
            file_state = "not_observed"
        elif file_data.get("status") == "success":
            object_type = file_data.get("item_type", "file")
            if object_type == "file":
                exists = True
                file_analysis = analyze_filesystem_acl(
                    file_data,
                    object_type="file",
                )
                file_state = _analysis_state(file_analysis)
            elif object_type == "directory":
                exists = False
                file_state = "not_observed"
            else:
                file_state = "inconclusive"
        else:
            file_state = "inconclusive"

    parent = _nearest_existing_directory(
        ntpath.dirname(candidate_path),
        acl_by_key,
    )
    parent_state = (
        _analysis_state(parent.get("analysis"))
        if parent.get("status") == "success"
        else (
            "not_observed"
            if parent.get("status") == "blocked_by_file"
            else "inconclusive"
        )
    )

    if "potential" in {file_state, parent_state}:
        status = "exploitability_potential"
        reason = (
            "A non-privileged ACE with file-creation or directory-security rights was "
            "observed on the candidate executable or its nearest existing "
            "parent directory."
        )
    elif file_state == "inconclusive" or parent_state == "inconclusive":
        status = "inconclusive"
        reason = (
            "The candidate executable or its parent-directory permissions "
            "could not be assessed completely."
        )
    else:
        status = "exploitability_not_observed"
        reason = (
            "No candidate executable file was found with non-privileged write "
            "permissions, and no such permissions were observed on its nearest "
            "existing parent directory."
        )

    return {
        "path": candidate_path,
        "exists": exists,
        "object_type": object_type,
        "file_acl_analysis": file_analysis,
        "nearest_existing_parent": parent.get("nearest_existing_directory"),
        "parent_directory_analysis": parent.get("analysis"),
        "status": status,
        "reason": reason,
        "effective_access_confirmed": False,
        "exploitability_confirmed": False,
    }


def _assess_intended_executable(
    executable_path: str,
    acl_by_key: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    file_data = acl_by_key.get(_path_key(executable_path))
    file_analysis = None
    exists: bool | None = None
    file_state = "inconclusive"

    if isinstance(file_data, dict):
        if file_data.get("status") == "not_found":
            exists = False
            file_state = "inconclusive"
        elif file_data.get("status") == "success":
            item_type = file_data.get("item_type", "file")
            if item_type == "file":
                exists = True
                file_analysis = analyze_filesystem_acl(
                    file_data,
                    object_type="file",
                )
                file_state = _analysis_state(file_analysis)
            elif item_type == "directory":
                exists = False
                file_state = "inconclusive"
            else:
                file_state = "inconclusive"

    parent = _nearest_existing_directory(
        ntpath.dirname(executable_path),
        acl_by_key,
    )
    parent_state = (
        _analysis_state(parent.get("analysis"))
        if parent.get("status") == "success"
        else "inconclusive"
    )

    if "potential" in {file_state, parent_state}:
        assessment = "potential_write_permissions_detected"
    elif file_state == "inconclusive" or parent_state == "inconclusive":
        assessment = "inconclusive"
    else:
        assessment = "no_non_privileged_write_permissions_observed"

    return {
        "path": executable_path,
        "exists": exists,
        "file_acl_analysis": file_analysis,
        "nearest_existing_parent": parent.get("nearest_existing_directory"),
        "parent_directory_analysis": parent.get("analysis"),
        "assessment": assessment,
        "effective_access_confirmed": False,
    }


def _is_well_quoted(value: str) -> bool:
    if not value.startswith('"'):
        return False
    closing_quote = value.find('"', 1)
    return closing_quote != -1 and (
        closing_quote == len(value) - 1
        or value[closing_quote + 1].isspace()
    )


def _requires_assessment(value: str) -> bool:
    if value.startswith('"'):
        return not _is_well_quoted(value)
    match = _EXE_END_PATTERN.search(value)
    return bool(match and any(char.isspace() for char in value[:match.end()]))


def inspect_unquoted_service_paths(
    services: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Assess candidate paths and ACLs for services flagged by SSI-002.

    Candidate files and all directory ancestors are inspected through the
    existing bounded, read-only PowerShell ACL collector. Reparse-point
    components and mapped network drives remain inconclusive and are not
    followed. No candidate executable is launched.
    """
    assessments: list[dict[str, Any] | None] = [None] * len(services)
    details_by_index: dict[int, dict[str, Any]] = {}
    requested_paths: dict[str, str] = {}

    def register(path: str) -> None:
        requested_paths.setdefault(_path_key(path), ntpath.normpath(path))

    for index, service in enumerate(services):
        if not isinstance(service, dict):
            continue
        binary_path = service.get("binary_path")
        if not isinstance(binary_path, str):
            continue
        value = binary_path.strip()
        if not value or not _requires_assessment(value):
            continue

        details = get_unquoted_executable_details(value)
        if details is None:
            assessments[index] = {
                "service_name": service.get("name"),
                "display_name": service.get("display_name"),
                "binary_path": binary_path,
                "executable_path": None,
                "candidate_count": 0,
                "candidates": [],
                "intended_executable": None,
                "status": "inconclusive",
                "reason": (
                    "The service path is malformed or unsupported; safe local "
                    "candidate extraction was not possible."
                ),
                "effective_access_confirmed": False,
                "exploitability_confirmed": False,
            }
            continue

        details_by_index[index] = details
        executable_path = details["executable_path"]
        register(executable_path)
        for directory in _path_ancestors(ntpath.dirname(executable_path)):
            register(directory)

        for candidate in details["candidate_paths"]:
            register(candidate)
            for directory in _path_ancestors(ntpath.dirname(candidate)):
                register(directory)

    if not requested_paths:
        return [item for item in assessments if item is not None]

    try:
        collected = get_paths_permissions(list(requested_paths.values()))
    except Exception as error:
        collected = {
            path: {
                "path": path,
                "status": "error",
                "error": f"Unexpected ACL batch failure: {error}",
            }
            for path in requested_paths.values()
        }

    acl_by_key = {
        key: collected.get(
            path,
            {
                "path": path,
                "status": "error",
                "error": "ACL batch collector returned no result.",
            },
        )
        for key, path in requested_paths.items()
    }

    for index, details in details_by_index.items():
        service = services[index]
        executable_path = details["executable_path"]
        candidate_results = [
            _assess_candidate(candidate, acl_by_key)
            for candidate in details["candidate_paths"]
        ]
        intended_executable = _assess_intended_executable(
            executable_path,
            acl_by_key,
        )

        candidate_statuses = {
            result["status"]
            for result in candidate_results
        }
        if "exploitability_potential" in candidate_statuses:
            status = "exploitability_potential"
            reason = (
                "At least one candidate path has a non-privileged write-related "
                "permission that warrants investigation."
            )
        elif candidate_statuses == {"exploitability_not_observed"}:
            status = "exploitability_not_observed"
            reason = (
                "All candidate paths were assessed; no candidate file or "
                "nearest existing parent directory showed non-privileged "
                "write-related permissions."
            )
        else:
            status = "inconclusive"
            reason = (
                "One or more candidate paths could not be assessed completely."
            )

        assessments[index] = {
            "service_name": service.get("name"),
            "display_name": service.get("display_name"),
            "binary_path": service.get("binary_path"),
            "executable_path": executable_path,
            "candidate_count": len(candidate_results),
            "candidates": candidate_results,
            "intended_executable": intended_executable,
            "status": status,
            "reason": reason,
            "effective_access_confirmed": False,
            "exploitability_confirmed": False,
        }

    return [item for item in assessments if item is not None]
