import json
import subprocess

import pytest

from system_inspector import firewall_inspector


def _completed(stdout, returncode=0, stderr=""):
    return subprocess.CompletedProcess(
        args=["powershell.exe"],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def test_collects_firewall_profiles_network_profiles_and_allow_rules(monkeypatch):
    payload = {
        "profiles": [{
            "name": "Public",
            "enabled": True,
            "default_inbound_action": "Block",
            "default_outbound_action": "Allow",
        }],
        "network_profiles": [{
            "interface_alias": "Ethernet",
            "network_category": "Public",
        }],
        "inbound_allow_rules": [{
            "name": "ExampleRule",
            "display_name": "Example inbound rule",
            "profile": "Public",
            "protocol": "TCP",
            "local_ports": ["445"],
            "remote_addresses": ["LocalSubnet"],
        }],
    }
    monkeypatch.setattr(firewall_inspector.platform, "system", lambda: "Windows")
    monkeypatch.setattr(firewall_inspector.shutil, "which", lambda name: "pwsh.exe")
    monkeypatch.setattr(
        firewall_inspector.subprocess,
        "run",
        lambda *args, **kwargs: _completed(json.dumps(payload)),
    )

    result = firewall_inspector.get_firewall_snapshot()

    assert result["profiles"][0]["default_inbound_action"] == "Block"
    assert result["network_profiles"][0]["network_category"] == "Public"
    assert result["inbound_allow_rules"][0]["local_ports"] == ["445"]
    assert result["rule_correlation"]["status"] == "not_performed"


def test_normalizes_single_firewall_objects(monkeypatch):
    payload = {
        "profiles": {
            "name": "Public",
            "enabled": True,
            "default_inbound_action": "Block",
        },
        "network_profiles": None,
        "inbound_allow_rules": {
            "name": "OneRule",
            "local_ports": ["Any"],
        },
    }
    monkeypatch.setattr(firewall_inspector.platform, "system", lambda: "Windows")
    monkeypatch.setattr(firewall_inspector.shutil, "which", lambda name: "pwsh.exe")
    monkeypatch.setattr(
        firewall_inspector.subprocess,
        "run",
        lambda *args, **kwargs: _completed(json.dumps(payload)),
    )

    result = firewall_inspector.get_firewall_snapshot()

    assert len(result["profiles"]) == 1
    assert result["network_profiles"] == []
    assert len(result["inbound_allow_rules"]) == 1


def test_rejects_non_windows_platform(monkeypatch):
    monkeypatch.setattr(firewall_inspector.platform, "system", lambda: "Linux")

    with pytest.raises(OSError, match="only available on Windows"):
        firewall_inspector.get_firewall_snapshot()


def test_reports_powershell_failure(monkeypatch):
    monkeypatch.setattr(firewall_inspector.platform, "system", lambda: "Windows")
    monkeypatch.setattr(firewall_inspector.shutil, "which", lambda name: None)
    monkeypatch.setattr(
        firewall_inspector.subprocess,
        "run",
        lambda *args, **kwargs: _completed("", returncode=1, stderr="Access denied."),
    )

    with pytest.raises(RuntimeError, match="Access denied"):
        firewall_inspector.get_firewall_snapshot()


def test_rejects_invalid_json(monkeypatch):
    monkeypatch.setattr(firewall_inspector.platform, "system", lambda: "Windows")
    monkeypatch.setattr(firewall_inspector.shutil, "which", lambda name: "pwsh.exe")
    monkeypatch.setattr(
        firewall_inspector.subprocess,
        "run",
        lambda *args, **kwargs: _completed("not-json"),
    )

    with pytest.raises(RuntimeError, match="invalid JSON"):
        firewall_inspector.get_firewall_snapshot()


def test_rejects_invalid_rule_collection_shape(monkeypatch):
    payload = {
        "profiles": [],
        "network_profiles": [],
        "inbound_allow_rules": "not-an-array",
    }
    monkeypatch.setattr(firewall_inspector.platform, "system", lambda: "Windows")
    monkeypatch.setattr(firewall_inspector.shutil, "which", lambda name: "pwsh.exe")
    monkeypatch.setattr(
        firewall_inspector.subprocess,
        "run",
        lambda *args, **kwargs: _completed(json.dumps(payload)),
    )

    with pytest.raises(ValueError, match="inbound allow rules"):
        firewall_inspector.get_firewall_snapshot()
