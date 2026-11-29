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
    assert "Listening ports: 1" in output
    assert "Collection status: 0 errors, 0 skipped, 1 partial" in output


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
