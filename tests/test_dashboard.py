import json
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from system_inspector.dashboard import (
    DashboardState,
    build_dashboard_summary,
    create_dashboard_server,
)


def sample_report():
    return {
        "generated_at": "2026-11-29T12:00:00+00:00",
        "collection_status": {
            "processes": {
                "status": "success",
                "partial": True,
                "skipped_items": 2,
                "message": "2 processes were inaccessible; inventory is partial.",
            },
            "services": {"status": "error", "message": "Access denied."},
            "service_acl": {"status": "skipped", "reason": "Services unavailable."},
            "udp_endpoints": {"status": "success"},
            "firewall": {"status": "success"},
            "service_path_assessments": {"status": "success"},
        },
        "system": {
            "hostname": "test-host",
            "operating_system": "Windows",
            "os_release": "11",
            "architecture": "AMD64",
            "python_version": "3.13.0",
        },
        "processes": [{"pid": 10}, {"pid": 11}],
        "listening_ports": [
            {
                "address": "0.0.0.0",
                "port": 8080,
                "pid": 10,
                "process_name": "example.exe",
            },
            {
                "address": "127.0.0.1",
                "port": 9000,
                "pid": 11,
                "process_name": "local.exe",
            },
        ],
        "udp_endpoints": [
            {
                "address": "0.0.0.0",
                "port": 5355,
                "pid": 10,
                "process_name": "example.exe",
                "endpoint_type": "udp_bound_socket",
            },
            {
                "address": "127.0.0.1",
                "port": 1900,
                "pid": 11,
                "process_name": "local.exe",
                "endpoint_type": "udp_bound_socket",
            },
        ],
        "firewall": {
            "profiles": [
                {"name": "Domain", "enabled": True, "default_inbound_action": "Block"},
                {"name": "Private", "enabled": False, "default_inbound_action": "Block"},
                {"name": "Public", "enabled": True, "default_inbound_action": "Block"},
            ],
            "network_profiles": [
                {"interface_alias": "Ethernet", "network_category": "Public"},
            ],
            "inbound_allow_rules": [
                {"name": "ExampleInbound", "display_name": "Example inbound rule"},
            ],
            "rule_correlation": {"status": "not_performed"},
        },
        "services": [
            {"name": "RunningService", "status": "running"},
            {"name": "StoppedService", "status": "stopped"},
        ],
        "security_findings": [
            {"rule_id": "SSI-001", "severity": "low"},
            {"rule_id": "SSI-002", "severity": "medium"},
        ],
        "service_directory_permissions": [
            {
                "status": "success",
                "analysis": {
                    "assessment": "potential_write_permissions_detected",
                    "potential_write_aces": [{}],
                    "privileged_write_aces": [],
                    "deny_write_aces": [],
                    "unresolved_write_aces": [{}],
                },
            },
            {
                "status": "success",
                "analysis": {
                    "assessment": "inconclusive",
                    "potential_write_aces": [],
                    "privileged_write_aces": [],
                    "deny_write_aces": [],
                },
            },
        ],
        "service_file_permissions": [
            {
                "status": "inconclusive",
                "analysis": None,
            }
        ],
        "service_path_assessments": [
            {"service_name": "Safe", "status": "exploitability_not_observed"},
            {"service_name": "Potential", "status": "exploitability_potential"},
            {"service_name": "Unknown", "status": "inconclusive"},
        ],
    }


def wait_until(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return bool(predicate())

def test_dashboard_starts_empty_and_collects_a_new_snapshot_each_time(monkeypatch):
    from system_inspector import dashboard

    hostnames = iter(["first-machine", "second-machine"])
    calls = []

    def fresh_local_collection():
        hostname = next(hostnames)
        calls.append(hostname)
        report = sample_report()
        report["system"]["hostname"] = hostname
        return report

    monkeypatch.setattr(dashboard, "collect_report", fresh_local_collection)

    for expected_hostname in ("first-machine", "second-machine"):
        state = DashboardState()
        initial = state.public_state()
        assert initial["scan_status"] == "starting"
        assert initial["scan_version"] == 0
        assert initial["summary"] == {}
        assert state.report() is None

        state.start()
        try:
            assert wait_until(lambda current_state=state: current_state.public_state()["scan_version"] == 1)
            assert state.report()["system"]["hostname"] == expected_hostname
        finally:
            state.stop()

    assert calls == ["first-machine", "second-machine"]


def test_dashboard_report_endpoint_has_no_previous_report_before_first_scan():
    state = DashboardState(interval_seconds=60, scanner=sample_report)
    server = create_dashboard_server("127.0.0.1", 0, state)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}"

    try:
        status = json.loads(urlopen(f"{base_url}/api/state").read())
        assert status["scan_status"] == "starting"
        assert status["scan_version"] == 0

        with pytest.raises(HTTPError) as error:
            urlopen(f"{base_url}/api/report")
        assert error.value.code == 503

        page_response = urlopen(base_url)
        page = page_response.read().decode("utf-8")
        assert page_response.headers["Cache-Control"] == "no-store"
        assert 'id="loadingState"' in page
        assert 'id="dashboardContent" hidden' in page
        assert "Nenhum relatório anterior é carregado" in page

        state.start()
        assert wait_until(lambda: state.public_state()["scan_version"] == 1)
        report = json.loads(urlopen(f"{base_url}/api/report").read())
        assert report["system"]["hostname"] == "test-host"
    finally:
        state.stop()
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=2)



def test_build_dashboard_summary_counts_system_evidence():
    summary = build_dashboard_summary(sample_report())

    assert summary["hostname"] == "test-host"
    assert summary["platform"] == "Windows"
    assert summary["collection"] == {
        "total": 6,
        "successful": 3,
        "partial": 1,
        "errors": 1,
        "skipped": 1,
        "unsupported": 0,
    }
    assert summary["processes_total"] == 2
    assert summary["listening_ports_total"] == 2
    assert summary["wildcard_listeners"] == 1
    assert summary["udp_endpoints_total"] == 2
    assert summary["wildcard_udp_endpoints"] == 1
    assert summary["firewall_profiles_total"] == 3
    assert summary["firewall_profiles_enabled"] == 2
    assert summary["active_network_profiles"] == 1
    assert summary["active_network_categories"] == ["Public"]
    assert summary["inbound_allow_rules_total"] == 1
    assert summary["firewall_rule_correlation"] == "not_performed"
    assert summary["services_total"] == 2
    assert summary["services_running"] == 1
    assert summary["findings_total"] == 2
    assert summary["findings_by_severity"] == {"low": 1, "medium": 1}
    assert summary["directory_acl"]["potential_write_aces"] == 1
    assert summary["directory_acl"]["unresolved_write_aces"] == 1
    assert summary["directory_acl"]["inconclusive"] == 1
    assert summary["file_acl"]["inconclusive"] == 1
    assert summary["service_path_assessment"] == {
        "total": 3,
        "potential": 1,
        "not_observed": 1,
        "inconclusive": 1,
    }


def test_dashboard_state_runs_initial_and_requested_scans():
    calls = []

    def scanner():
        calls.append(len(calls) + 1)
        return sample_report()

    state = DashboardState(interval_seconds=60, scanner=scanner)
    state.start()
    try:
        assert wait_until(lambda: state.public_state()["scan_version"] == 1)
        assert state.public_state()["scan_status"] == "ready"
        assert state.request_scan() is True
        assert wait_until(lambda: state.public_state()["scan_version"] == 2)
        assert calls == [1, 2]
    finally:
        state.stop()




def test_dashboard_state_accepts_only_one_queued_scan_request():
    state = DashboardState(interval_seconds=60, scanner=sample_report)
    state._state["scan_status"] = "ready"

    assert state.request_scan() is True
    assert state.public_state()["scan_status"] == "queued"
    assert state.request_scan() is False
    state.stop()


def test_dashboard_state_prevents_overlapping_scans():
    scan_started = threading.Event()
    release_scan = threading.Event()

    def scanner():
        scan_started.set()
        release_scan.wait(timeout=2)
        return sample_report()

    state = DashboardState(interval_seconds=60, scanner=scanner)
    state.start()
    try:
        assert scan_started.wait(timeout=2)
        assert state.request_scan() is False
        assert state.public_state()["scan_status"] == "running"
    finally:
        release_scan.set()
        state.stop()


def test_dashboard_state_preserves_last_good_report_after_failure():
    calls = []

    def scanner():
        calls.append(True)
        if len(calls) == 1:
            return sample_report()
        raise RuntimeError("Simulated collection failure.")

    state = DashboardState(interval_seconds=60, scanner=scanner)
    state.start()
    try:
        assert wait_until(lambda: state.public_state()["scan_version"] == 1)
        assert state.request_scan() is True
        assert wait_until(lambda: state.public_state()["scan_status"] == "error")
        assert state.public_state()["scan_version"] == 1
        assert state.report()["system"]["hostname"] == "test-host"
        assert state.public_state()["last_error"] == "Simulated collection failure."
    finally:
        state.stop()




def test_dashboard_response_ignores_client_disconnect_during_write():
    from system_inspector.dashboard import DashboardRequestHandler

    class BrokenWriter:
        def write(self, body):
            raise BrokenPipeError("browser disconnected")

    class FakeHandler:
        command = "GET"
        wfile = BrokenWriter()
        def send_response(self, status):
            return None

        def send_header(self, name, value):
            return None

        def end_headers(self):
            return None

        def _headers(self, content_type, length):
            return None

    DashboardRequestHandler._send_bytes(
        FakeHandler(),
        200,
        b"test",
        "text/plain",
    )

def test_dashboard_server_exposes_local_health_state_report_and_assets():
    state = DashboardState(interval_seconds=60, scanner=sample_report)
    server = create_dashboard_server("127.0.0.1", 0, state)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    state.start()
    base_url = f"http://127.0.0.1:{server.server_port}"

    try:
        health = json.loads(urlopen(f"{base_url}/healthz").read())
        assert health["ok"] is True

        assert wait_until(lambda: state.public_state()["scan_version"] == 1)

        status = json.loads(urlopen(f"{base_url}/api/state").read())
        assert status["scan_status"] == "ready"
        assert status["summary"]["listening_ports_total"] == 2
        assert "report" not in status

        report = json.loads(urlopen(f"{base_url}/api/report").read())
        assert report["system"]["hostname"] == "test-host"

        page = urlopen(base_url).read().decode("utf-8")
        app = urlopen(f"{base_url}/assets/app.js").read().decode("utf-8")
        assert "SSI | Estado do sistema" in page
        assert 'class="topbar"' not in page
        assert 'Local security overview' not in page
        assert 'id="processesTable"' in page
        assert 'id="aclTable"' in page
        assert "POLL_INTERVAL_MS = 3000" in app
        assert "function renderAclChecks" in app
        assert "function renderFirewallSnapshot" in app
        assert 'id="udpEndpointsTable"' in page
        assert 'id="firewallRulesTable"' in page
        assert 'id="servicePathAssessments"' in page
        assert "function renderServicePathAssessments" in app
        assert "ignored_non_file_creation_aces" in app
        assert 'id="loadingHeadline"' in page
        assert "Nenhum relatório guardado será reutilizado" in app
        assert 'unsupported: "Não suportado"' in app
        assert '"Parcial"' in app
        assert "Recolha incompleta" in app
    finally:
        state.stop()
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=2)


def test_dashboard_server_accepts_local_scan_request():
    state = DashboardState(interval_seconds=60, scanner=sample_report)
    server = create_dashboard_server("127.0.0.1", 0, state)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    state.start()
    base_url = f"http://127.0.0.1:{server.server_port}"

    try:
        assert wait_until(lambda: state.public_state()["scan_version"] == 1)
        request = Request(
            f"{base_url}/api/scan",
            data=b"",
            method="POST",
            headers={"Origin": base_url},
        )
        with urlopen(request) as response:
            payload = json.loads(response.read())
            assert response.status == 202
            assert payload["accepted"] is True
        assert wait_until(lambda: state.public_state()["scan_version"] == 2)
    finally:
        state.stop()
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=2)


def test_dashboard_rejects_cross_origin_scan_request():
    state = DashboardState(interval_seconds=60, scanner=sample_report)
    server = create_dashboard_server("127.0.0.1", 0, state)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}"

    try:
        request = Request(
            f"{base_url}/api/scan",
            data=b"",
            method="POST",
            headers={"Origin": "http://example.invalid"},
        )
        with pytest.raises(HTTPError) as error:
            urlopen(request)
        assert error.value.code == 403
    finally:
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=2)




def test_dashboard_rejects_scan_request_without_origin_header():
    state = DashboardState(interval_seconds=60, scanner=sample_report)
    server = create_dashboard_server("127.0.0.1", 0, state)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}"

    try:
        request = Request(
            f"{base_url}/api/scan",
            data=b"",
            method="POST",
        )
        with pytest.raises(HTTPError) as error:
            urlopen(request)
        assert error.value.code == 403
    finally:
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=2)

def test_dashboard_server_refuses_non_loopback_bind():
    state = DashboardState(interval_seconds=60, scanner=sample_report)
    with pytest.raises(ValueError, match="loopback"):
        create_dashboard_server("0.0.0.0", 0, state)


def test_dashboard_requires_safe_scan_interval():
    with pytest.raises(ValueError, match="at least 15"):
        DashboardState(interval_seconds=1, scanner=sample_report)
