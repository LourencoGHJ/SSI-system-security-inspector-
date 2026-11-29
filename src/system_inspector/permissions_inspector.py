"""Collect Windows filesystem ACLs in bounded PowerShell batches."""

import json
import os
import shutil
import subprocess
import typing


_MAX_PATHS_PER_BATCH = 64
_BATCH_TIMEOUT_SECONDS = 45

_ACL_BATCH_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$targets = ConvertFrom-Json -InputObject $env:SSI_TARGET_PATHS_JSON

$results = @(
    foreach ($target in @($targets)) {
        $path = [string]$target

        try {
            $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
            $rules = @(
                foreach ($rule in $acl.Access) {
                    $identitySid = $null
                    try {
                        $identitySid = $rule.IdentityReference.Translate(
                            [System.Security.Principal.SecurityIdentifier]
                        ).Value
                    }
                    catch {
                        $identitySid = $null
                    }

                    [PSCustomObject]@{
                        identity = $rule.IdentityReference.Value
                        identity_sid = $identitySid
                        rights_value = [long]$rule.FileSystemRights
                        access_type = $rule.AccessControlType.ToString()
                        is_inherited = $rule.IsInherited
                        inheritance_flags = $rule.InheritanceFlags.ToString()
                        propagation_flags = $rule.PropagationFlags.ToString()
                    }
                }
            )

            [PSCustomObject]@{
                path = $path
                owner = $acl.Owner
                access_rules = $rules
                status = 'success'
            }
        }
        catch {
            [PSCustomObject]@{
                path = $path
                status = 'error'
                error = $_.Exception.Message
            }
        }
    }
)

ConvertTo-Json -InputObject $results -Depth 6 -Compress
"""


def _error_result(path: str, message: str) -> dict[str, typing.typing.Any]:
    return {"path": path, "status": "error", "error": message}


def _validate_acl_result(
    path: str,
    result: typing.Any,
) -> dict[str, typing.Any]:
    """Validate and normalize one PowerShell ACL result."""
    if not isinstance(result, dict):
        return _error_result(path, "Invalid ACL response structure.")

    status = result.get("status")
    if status == "error":
        return {
            "path": path,
            "status": "error",
            "error": str(result.get("error") or "ACL collection failed."),
        }

    if status != "success":
        return _error_result(path, "Missing or invalid ACL response status.")

    access_rules = result.get("access_rules")
    if not isinstance(access_rules, list):
        return _error_result(path, "Invalid ACL access rules structure.")

    normalized_rules: list[dict[str, typing.Any]] = []
    for rule in access_rules:
        if not isinstance(rule, dict):
            return _error_result(path, "Invalid ACL access rule.")

        rights_value = rule.get("rights_value")
        if isinstance(rights_value, bool):
            return _error_result(path, "Invalid ACL rights value.")

        try:
            rights_mask = int(rights_value) & 0xFFFFFFFF
        except (TypeError, ValueError):
            return _error_result(path, "Invalid ACL rights value.")

        normalized = dict(rule)
        normalized["rights_value"] = rights_mask
        normalized_rules.append(normalized)

    normalized_result = dict(result)
    normalized_result["path"] = path
    normalized_result["access_rules"] = normalized_rules
    return normalized_result


def _path_batches(paths: list[str]) -> list[list[str]]:
    """Return bounded chunks to keep environment payloads predictable."""
    return [
        paths[start : start + _MAX_PATHS_PER_BATCH]
        for start in range(0, len(paths), _MAX_PATHS_PER_BATCH)
    ]


def _collect_acl_batch(paths: list[str]) -> dict[str, dict[str, typing.Any]]:
    environment = os.environ.copy()
    environment["SSI_TARGET_PATHS_JSON"] = json.dumps(
        paths,
        ensure_ascii=True,
        separators=(",", ":"),
    )
    powershell = (
        shutil.which("pwsh.exe")
        or shutil.which("powershell.exe")
        or "powershell.exe"
    )

    try:
        completed = subprocess.run(
            [
                powershell,
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _ACL_BATCH_SCRIPT,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_BATCH_TIMEOUT_SECONDS,
            check=False,
            env=environment,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return {
            path: _error_result(path, str(error))
            for path in paths
        }

    if completed.returncode != 0:
        message = completed.stderr.strip() or "PowerShell execution failed."
        return {
            path: _error_result(path, message)
            for path in paths
        }

    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return {
            path: _error_result(path, "Invalid JSON returned by PowerShell.")
            for path in paths
        }

    raw_results = payload if isinstance(payload, list) else [payload]
    requested = set(paths)
    results: dict[str, dict[str, typing.Any]] = {}

    for raw_result in raw_results:
        if not isinstance(raw_result, dict):
            continue
        returned_path = raw_result.get("path")
        if not isinstance(returned_path, str) or returned_path not in requested:
            continue
        results[returned_path] = _validate_acl_result(
            returned_path,
            raw_result,
        )

    for path in paths:
        results.setdefault(
            path,
            _error_result(path, "PowerShell did not return this ACL result."),
        )

    return results


def get_paths_permissions(paths: list[str]) -> dict[str, dict[str, typing.Any]]:
    """Collect ACLs for multiple files/directories with bounded process count.

    Each path receives an independent result. A failure on one object does not
    discard successful results for other objects in the same PowerShell batch.
    """
    unique_paths = list(dict.fromkeys(
        path for path in paths
        if isinstance(path, str) and path
    ))
    results: dict[str, dict[str, typing.Any]] = {}

    for batch in _path_batches(unique_paths):
        results.update(_collect_acl_batch(batch))

    return results


def _get_path_permissions(path: str) -> dict[str, typing.Any]:
    """Backward-compatible single-path ACL collection API."""
    return get_paths_permissions([path]).get(
        path,
        _error_result(path, "ACL collector returned no result."),
    )


def get_directory_permissions(directory_path: str) -> dict[str, typing.Any]:
    """Collect ACL information for a directory."""
    return _get_path_permissions(directory_path)


def get_file_permissions(file_path: str) -> dict[str, typing.Any]:
    """Collect ACL information for a file."""
    return _get_path_permissions(file_path)
