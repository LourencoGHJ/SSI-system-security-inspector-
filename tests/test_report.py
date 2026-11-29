import json
from copy import deepcopy

from system_inspector import report_generator


def mock_system_data(
    monkeypatch,
    listening_ports=None,
    binary_path="C:\\Example\\service.exe",
):
    monkeypatch.setattr(
        report_generator.platform,
        "system",
        lambda: "Windows",
    )
    monkeypatch.setattr(
        report_generator.system_info,
        "get_system_info",
        lambda: {"hostname": "test-pc"},
    )
    monkeypatch.setattr(
        report_generator.process_inspector,
        "collect_running_processes",
        lambda: ([{"pid": 123, "name": "example.exe", "username": "user"}], 0),
    )
    monkeypatch.setattr(
        report_generator.network_inspector,
        "get_listening_ports",
        lambda: listening_ports or [],
    )
    monkeypatch.setattr(
        report_generator.network_inspector,
        "get_udp_endpoints",
        lambda: [{
            "address": "127.0.0.1",
            "port": 5353,
            "pid": 123,
            "process_name": "example.exe",
            "endpoint_type": "udp_bound_socket",
        }],
    )
    monkeypatch.setattr(
        report_generator.firewall_inspector,
        "get_firewall_snapshot",
        lambda: {
            "profiles": [{
                "name": "Public",
                "enabled": True,
                "default_inbound_action": "Block",
            }],
            "network_profiles": [{
                "interface_alias": "Ethernet",
                "network_category": "Public",
            }],
            "inbound_allow_rules": [],
            "rule_correlation": {"status": "not_performed"},
        },
    )
    monkeypatch.setattr(
        report_generator.service_inspector,
        "collect_windows_services",
        lambda: ([{
            "name": "ExampleService",
            "display_name": "Example Service",
            "status": "running",
            "start_type": "automatic",
            "pid": 123,
            "binary_path": binary_path,
            "username": "LocalSystem",
        }], 0),
    )
    monkeypatch.setattr(
        report_generator.service_permissions_inspector,
        "inspect_service_permissions",
        lambda services: [],
    )
    monkeypatch.setattr(
        report_generator.service_file_permissions_inspector,
        "inspect_service_file_permissions",
        lambda services: [],
    )
    monkeypatch.setattr(
        report_generator.service_path_assessment_inspector,
        "inspect_unquoted_service_paths",
        lambda services: [],
    )


def test_generate_report_contains_expected_sections(monkeypatch, tmp_path):
    mock_system_data(
        monkeypatch,
        listening_ports=[{
            "address": "127.0.0.1",
            "port": 8080,
            "pid": 123,
            "process_name": "example.exe",
        }],
    )

    output_path = tmp_path / "reports" / "security-report.json"
    report = report_generator.generate_report(output_path)

    assert set(report) == {
        "schema_version",
        "generated_at",
        "platform_support",
        "collection_status",
        "system",
        "processes",
        "listening_ports",
        "udp_endpoints",
        "firewall",
        "services",
        "service_directory_permissions",
        "service_file_permissions",
        "service_path_assessments",
        "security_findings",
    }
    assert report["schema_version"] == 3
    assert report["collection_status"]["system"]["status"] == "success"
    assert report["collection_status"]["listening_ports"]["status"] == "success"
    assert report["system"]["hostname"] == "test-pc"
    assert len(report["processes"]) == 1
    assert len(report["listening_ports"]) == 1
    assert len(report["udp_endpoints"]) == 1
    assert report["firewall"]["profiles"][0]["name"] == "Public"
    assert len(report["services"]) == 1
    assert report["services"][0]["name"] == "ExampleService"
    assert report["services"][0]["username"] == "LocalSystem"
    assert report["service_directory_permissions"] == []
    assert report["service_path_assessments"] == []
    assert report["security_findings"] == []
    assert output_path.exists()


def test_generate_report_writes_valid_json(monkeypatch, tmp_path):
    mock_system_data(
        monkeypatch,
        listening_ports=[{
            "address": "0.0.0.0",
            "port": 8080,
            "pid": 123,
            "process_name": "example.exe",
        }],
    )

    output_path = tmp_path / "security-report.json"
    report_generator.generate_report(output_path)

    saved_report = json.loads(output_path.read_text(encoding="utf-8"))

    assert saved_report["system"]["hostname"] == "test-pc"
    assert saved_report["processes"][0]["name"] == "example.exe"
    assert saved_report["service_directory_permissions"] == []
    assert len(saved_report["security_findings"]) == 1
    assert saved_report["security_findings"][0]["rule_id"] == "SSI-001"
    assert saved_report["security_findings"][0]["evidence"]["port"] == 8080


def test_generate_report_includes_unquoted_service_path_finding(
    monkeypatch,
    tmp_path,
):
    mock_system_data(
        monkeypatch,
        binary_path="C:\\Program Files\\Example\\service.exe",
    )

    output_path = tmp_path / "security-report.json"
    report = report_generator.generate_report(output_path)

    assert len(report["security_findings"]) == 1

    finding = report["security_findings"][0]

    assert finding["rule_id"] == "SSI-002"
    assert finding["evidence"]["service_name"] == "ExampleService"
    assert finding["evidence"]["username"] == "LocalSystem"
    assert finding["evidence"]["exploitability_confirmed"] is False

    saved_report = json.loads(output_path.read_text(encoding="utf-8"))
    assert saved_report["security_findings"][0]["rule_id"] == "SSI-002"


def test_generate_report_includes_service_directory_permissions(
    monkeypatch,
    tmp_path,
):
    mock_system_data(monkeypatch)

    expected_permissions = [{
        "service_name": "ExampleService",
        "directory": "C:\\Example",
        "status": "success",
        "effective_access_confirmed": False,
    }]

    received_services = []

    def fake_inspect_service_permissions(services):
        received_services.extend(deepcopy(services))
        return expected_permissions

    monkeypatch.setattr(
        report_generator.service_permissions_inspector,
        "inspect_service_permissions",
        fake_inspect_service_permissions,
    )

    output_path = tmp_path / "security-report.json"
    report = report_generator.generate_report(output_path)

    assert len(received_services) == 1
    assert received_services[0]["name"] == "ExampleService"
    assert report["service_directory_permissions"] == expected_permissions

    saved_report = json.loads(output_path.read_text(encoding="utf-8"))
    assert saved_report["service_directory_permissions"] == expected_permissions



def test_generate_report_includes_service_file_permissions(
    monkeypatch,
    tmp_path,
):
    mock_system_data(monkeypatch)

    expected_permissions = [{
        "service_name": "ExampleService",
        "executable_path": "C:\\Example\\service.exe",
        "status": "success",
        "effective_access_confirmed": False,
    }]

    received_services = []

    def fake_inspect_service_file_permissions(services):
        received_services.extend(deepcopy(services))
        return expected_permissions

    monkeypatch.setattr(
        report_generator.service_file_permissions_inspector,
        "inspect_service_file_permissions",
        fake_inspect_service_file_permissions,
    )

    output_path = tmp_path / "security-report.json"
    report = report_generator.generate_report(output_path)

    assert len(received_services) == 1
    assert received_services[0]["name"] == "ExampleService"
    assert report["service_file_permissions"] == expected_permissions

    saved_report = json.loads(output_path.read_text(encoding="utf-8"))
    assert saved_report["service_file_permissions"] == expected_permissions


def test_generate_report_marks_windows_features_unsupported_on_linux(
    monkeypatch,
    tmp_path,
):
    mock_system_data(
        monkeypatch,
        listening_ports=[{
            "address": "0.0.0.0",
            "port": 8080,
            "pid": 123,
            "process_name": "example",
        }],
    )

    monkeypatch.setattr(
        report_generator.platform,
        "system",
        lambda: "Linux",
    )

    def unexpected_call(services):
        raise AssertionError("Windows-only inspection must not run on Linux.")

    monkeypatch.setattr(
        report_generator.service_permissions_inspector,
        "inspect_service_permissions",
        unexpected_call,
    )
    monkeypatch.setattr(
        report_generator.service_file_permissions_inspector,
        "inspect_service_file_permissions",
        unexpected_call,
    )

    output_path = tmp_path / "linux-report.json"
    report = report_generator.generate_report(output_path)

    assert report["services"] == []
    assert report["service_directory_permissions"] == []
    assert report["service_file_permissions"] == []
    assert report["service_path_assessments"] == []

    for feature in (
        "windows_services",
        "ssi_002_unquoted_service_paths",
        "ssi_003_service_directory_permissions",
        "ssi_004_service_file_permissions",
        "ssi_002_path_assessment",
        "windows_firewall_inspection",
    ):
        assert report["platform_support"][feature]["supported"] is False
        assert report["platform_support"][feature]["reason"]

    assert len(report["security_findings"]) == 1
    assert report["security_findings"][0]["rule_id"] == "SSI-001"



def test_collect_report_returns_snapshot_without_writing_files(
    monkeypatch,
    tmp_path,
):
    mock_system_data(monkeypatch)

    report = report_generator.collect_report()

    assert report["system"]["hostname"] == "test-pc"
    assert report["services"]
    assert not list(tmp_path.iterdir())



def test_collect_report_preserves_partial_results_and_records_source_errors(
    monkeypatch,
):
    mock_system_data(monkeypatch)

    def fail_network_collection():
        raise PermissionError("Network table access denied.")

    def fail_service_enumeration():
        raise RuntimeError("Service Control Manager unavailable.")

    monkeypatch.setattr(
        report_generator.network_inspector,
        "get_listening_ports",
        fail_network_collection,
    )
    monkeypatch.setattr(
        report_generator.service_inspector,
        "collect_windows_services",
        fail_service_enumeration,
    )

    report = report_generator.collect_report()

    assert report["processes"][0]["name"] == "example.exe"
    assert report["listening_ports"] == []
    assert report["services"] == []
    assert report["collection_status"]["processes"]["status"] == "success"
    assert report["collection_status"]["listening_ports"]["status"] == "error"
    assert report["collection_status"]["listening_ports"]["error_type"] == "PermissionError"
    assert report["collection_status"]["services"]["status"] == "error"
    assert report["collection_status"]["service_directory_permissions"]["status"] == "skipped"
    assert report["collection_status"]["service_file_permissions"]["status"] == "skipped"
    assert report["collection_status"]["service_path_assessments"]["status"] == "skipped"
    assert report["collection_status"]["ssi_001_detection"]["status"] == "skipped"
    assert report["collection_status"]["ssi_002_detection"]["status"] == "skipped"
    assert report["security_findings"] == []


def test_collect_report_marks_unsupported_windows_components_on_linux(
    monkeypatch,
):
    mock_system_data(monkeypatch)
    monkeypatch.setattr(report_generator.platform, "system", lambda: "Linux")

    report = report_generator.collect_report()

    assert report["collection_status"]["services"]["status"] == "unsupported"
    assert report["collection_status"]["firewall"]["status"] == "unsupported"
    assert report["collection_status"]["service_directory_permissions"]["status"] == "unsupported"
    assert report["collection_status"]["service_file_permissions"]["status"] == "unsupported"
    assert report["collection_status"]["ssi_002_detection"]["status"] == "unsupported"


def test_collect_report_records_partial_process_and_service_inventories(
    monkeypatch,
):
    mock_system_data(monkeypatch)

    monkeypatch.setattr(
        report_generator.process_inspector,
        "collect_running_processes",
        lambda: ([{"pid": 101, "name": "visible.exe", "username": "user"}], 2),
    )
    monkeypatch.setattr(
        report_generator.service_inspector,
        "collect_windows_services",
        lambda: ([{
            "name": "VisibleService",
            "display_name": "Visible Service",
            "status": "running",
            "start_type": "automatic",
            "pid": 101,
            "binary_path": "C:\\Example\\service.exe",
            "username": "LocalSystem",
        }], 1),
    )

    report = report_generator.collect_report()

    assert len(report["processes"]) == 1
    assert len(report["services"]) == 1
    assert report["collection_status"]["processes"] == {
        "status": "success",
        "partial": True,
        "skipped_items": 2,
        "message": (
            "2 item(s) were inaccessible or changed during collection; "
            "this inventory is partial."
        ),
    }
    assert report["collection_status"]["services"]["partial"] is True
    assert report["collection_status"]["services"]["skipped_items"] == 1
    for component in (
        "service_directory_permissions",
        "service_file_permissions",
        "service_path_assessments",
        "ssi_002_detection",
    ):
        assert report["collection_status"][component]["partial"] is True
        assert report["collection_status"][component]["skipped_items"] == 1
        assert "available services inventory" in report["collection_status"][component]["message"]


def test_collect_report_preserves_udp_and_firewall_collection_errors(monkeypatch):
    mock_system_data(monkeypatch)

    def fail_udp_collection():
        raise PermissionError("UDP table access denied.")

    def fail_firewall_collection():
        raise RuntimeError("NetSecurity module unavailable.")

    monkeypatch.setattr(
        report_generator.network_inspector,
        "get_udp_endpoints",
        fail_udp_collection,
    )
    monkeypatch.setattr(
        report_generator.firewall_inspector,
        "get_firewall_snapshot",
        fail_firewall_collection,
    )

    report = report_generator.collect_report()

    assert report["udp_endpoints"] == []
    assert report["collection_status"]["udp_endpoints"]["status"] == "error"
    assert report["collection_status"]["udp_endpoints"]["error_type"] == "PermissionError"
    assert report["firewall"]["profiles"] == []
    assert report["collection_status"]["firewall"]["status"] == "error"
    assert report["collection_status"]["firewall"]["error_type"] == "RuntimeError"


def test_collect_report_includes_path_assessment_and_links_it_to_ssi_002(
    monkeypatch,
):
    mock_system_data(
        monkeypatch,
        binary_path=r"C:\Program Files\Vendor\service.exe",
    )
    assessment = {
        "service_name": "ExampleService",
        "status": "exploitability_not_observed",
        "candidate_count": 1,
        "reason": "No non-privileged write permissions were observed.",
        "candidates": [],
        "effective_access_confirmed": False,
        "exploitability_confirmed": False,
    }
    monkeypatch.setattr(
        report_generator.service_path_assessment_inspector,
        "inspect_unquoted_service_paths",
        lambda services: [assessment],
    )

    report = report_generator.collect_report()

    assert report["schema_version"] == 3
    assert report["service_path_assessments"] == [assessment]
    assert (
        report["security_findings"][0]["evidence"]["path_assessment_status"]
        == "exploitability_not_observed"
    )
    assert (
        report["security_findings"][0]["evidence"]["candidate_paths_count"]
        == 1
    )
    assert (
        report["security_findings"][0]["evidence"]["path_assessment_reason"]
        == assessment["reason"]
    )
    assert (
        report["collection_status"]["service_path_assessments"]["status"]
        == "success"
    )
