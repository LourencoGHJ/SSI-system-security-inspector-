"""Collect read-only Windows Defender Firewall and network profile evidence."""

import json
import platform
import shutil
import subprocess
from typing import Any

_FIREWALL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

$profiles = @(
    Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
        [PSCustomObject]@{
            name = [string]$_.Name
            enabled = [bool]$_.Enabled
            default_inbound_action = [string]$_.DefaultInboundAction
            default_outbound_action = [string]$_.DefaultOutboundAction
            allow_inbound_rules = [string]$_.AllowInboundRules
            allow_local_firewall_rules = [string]$_.AllowLocalFirewallRules
            allow_local_ipsec_rules = [string]$_.AllowLocalIPsecRules
        }
    }
)

$networkProfiles = @(
    Get-NetConnectionProfile | ForEach-Object {
        [PSCustomObject]@{
            name = [string]$_.Name
            interface_alias = [string]$_.InterfaceAlias
            interface_index = [int]$_.InterfaceIndex
            network_category = [string]$_.NetworkCategory
            ipv4_connectivity = [string]$_.IPv4Connectivity
            ipv6_connectivity = [string]$_.IPv6Connectivity
        }
    }
)

$allowRules = @(
    foreach ($rule in @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -Action Allow)) {
        $portFilter = $rule | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue | Select-Object -First 1
        $addressFilter = $rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue | Select-Object -First 1
        $applicationFilter = $rule | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue | Select-Object -First 1
        $serviceFilter = $rule | Get-NetFirewallServiceFilter -ErrorAction SilentlyContinue | Select-Object -First 1

        [PSCustomObject]@{
            name = [string]$rule.Name
            display_name = [string]$rule.DisplayName
            profile = [string]$rule.Profile
            protocol = if ($null -ne $portFilter) { [string]$portFilter.Protocol } else { 'Any' }
            local_ports = if ($null -ne $portFilter) { @($portFilter.LocalPort | ForEach-Object { [string]$_ }) } else { @('Any') }
            remote_ports = if ($null -ne $portFilter) { @($portFilter.RemotePort | ForEach-Object { [string]$_ }) } else { @('Any') }
            local_addresses = if ($null -ne $addressFilter) { @($addressFilter.LocalAddress | ForEach-Object { [string]$_ }) } else { @('Any') }
            remote_addresses = if ($null -ne $addressFilter) { @($addressFilter.RemoteAddress | ForEach-Object { [string]$_ }) } else { @('Any') }
            program = if ($null -ne $applicationFilter) { [string]$applicationFilter.Program } else { 'Any' }
            service = if ($null -ne $serviceFilter) { [string]$serviceFilter.Service } else { 'Any' }
        }
    }
)

$result = [PSCustomObject]@{
    profiles = $profiles
    network_profiles = $networkProfiles
    inbound_allow_rules = $allowRules
}

ConvertTo-Json -InputObject $result -Depth 7 -Compress
"""


def _as_records(value: Any, field: str) -> list[dict[str, Any]]:
    """Normalize PowerShell's single-object and array JSON representations."""
    if value is None:
        return []
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list) and all(isinstance(item, dict) for item in value):
        return value
    raise ValueError(f"Invalid Windows Firewall {field} structure.")


def get_firewall_snapshot() -> dict[str, Any]:
    """Collect firewall profiles, active network categories and inbound allow rules.

    The returned rules are evidence for review. This function does not attempt
    to decide whether a specific socket is reachable through Windows Filtering
    Platform, because rule matching can depend on additional policy conditions.
    """
    if platform.system() != "Windows":
        raise OSError("Windows Firewall inspection is only available on Windows.")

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
                _FIREWALL_SCRIPT,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=45,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError(f"Windows Firewall collection failed: {error}") from error

    if completed.returncode != 0:
        message = completed.stderr.strip() or "PowerShell execution failed."
        raise RuntimeError(f"Windows Firewall collection failed: {message}")

    try:
        payload = json.loads(completed.stdout.lstrip("\ufeff"))
    except json.JSONDecodeError as error:
        raise RuntimeError(
            "Windows Firewall collector returned invalid JSON."
        ) from error

    if not isinstance(payload, dict):
        raise RuntimeError("Windows Firewall collector returned an invalid object.")

    return {
        "profiles": _as_records(payload.get("profiles"), "profiles"),
        "network_profiles": _as_records(
            payload.get("network_profiles"),
            "network profiles",
        ),
        "inbound_allow_rules": _as_records(
            payload.get("inbound_allow_rules"),
            "inbound allow rules",
        ),
        "rule_correlation": {
            "status": "not_performed",
            "message": (
                "Rules are collected as evidence; effective socket reachability "
                "is not inferred from rule presence alone."
            ),
        },
    }
