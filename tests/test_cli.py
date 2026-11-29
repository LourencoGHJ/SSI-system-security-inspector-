from system_inspector import cli


def test_scan_command_generates_report(monkeypatch, tmp_path, capsys):
    output_path = tmp_path / "report.json"

    monkeypatch.setattr(
        cli,
        "generate_report",
        lambda path: {
            "system": {"hostname": "test-pc"},
            "processes": [{}, {}],
            "listening_ports": [{}],
            "udp_endpoints": [{
                "address": "0.0.0.0",
                "port": 5355,
                "pid": 456,
                "process_name": "example.exe",
                "endpoint_type": "udp_bound_socket",
            }],
            "firewall": {
                "profiles": [{
                    "name": "Public",
                    "enabled": True,
                    "default_inbound_action": "Block",
                }],
                "inbound_allow_rules": [{"name": "ExampleInbound"}],
            },
            "security_findings": [],
            "service_directory_permissions": [{
                "status": "inconclusive",
            }],
            "service_file_permissions": [],
            "service_path_assessments": [
                {"status": "exploitability_not_observed"},
            ],
            "collection_status": {
                "processes": {
                    "status": "success",
                    "partial": True,
                    "skipped_items": 2,
                },
                "listening_ports": {"status": "success"},
            },
        },
    )

    result = cli.main(["scan", "--output", str(output_path)])
    output = capsys.readouterr().out

    assert result == 0
    assert "Hostname: test-pc" in output
    assert "Processes: 2" in output
    assert "TCP listening ports: 1" in output
    assert "UDP bound endpoints: 1" in output
    assert "Firewall evidence: 1 profiles, 1 inbound allow rules" in output
    assert (
        "Unquoted service path assessment: 1 checked, 0 potential, "
        "1 not observed, 0 inconclusive"
    ) in output
    assert (
        "Collection status: 0 errors, 0 skipped, 1 partial, "
        "1 inconclusive ACL items"
    ) in output


def test_scan_command_handles_output_errors(monkeypatch, capsys):
    def fail_to_generate_report(path):
        raise OSError("Permission denied")

    monkeypatch.setattr(
        cli,
        "generate_report",
        fail_to_generate_report,
    )

    result = cli.main(["scan"])
    output = capsys.readouterr().out

    assert result == 1
    assert "Scan failed: Permission denied" in output


def test_dashboard_command_starts_local_dashboard(monkeypatch):
    from system_inspector import dashboard

    calls = []
    monkeypatch.setattr(
        dashboard,
        "run_dashboard",
        lambda port, interval_seconds: calls.append(
            (port, interval_seconds)
        ),
    )

    result = cli.main([
        "dashboard",
        "--port",
        "9876",
        "--interval",
        "30",
    ])

    assert result == 0
    assert calls == [(9876, 30)]


def test_dashboard_command_rejects_too_fast_scan_interval():
    import pytest

    with pytest.raises(SystemExit):
        cli.main(["dashboard", "--interval", "1"])
