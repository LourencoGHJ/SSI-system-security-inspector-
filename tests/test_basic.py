import psutil

from system_inspector.network_inspector import (
    _get_process_name,
    get_listening_ports,
    get_udp_endpoints,
)
from system_inspector.process_inspector import (
    collect_running_processes,
    get_running_processes,
)
from system_inspector.system_info import get_system_info


def test_system_info_returns_expected_fields():
    info = get_system_info()

    assert set(info) == {
        "hostname",
        "operating_system",
        "os_release",
        "architecture",
        "python_version",
    }


def test_system_info_values_are_not_empty():
    info = get_system_info()

    assert all(isinstance(value, str) and value.strip() for value in info.values())


def test_process_inspector_returns_process_information(monkeypatch):
    class FakeProcess:
        info = {
            "pid": 123,
            "name": "example.exe",
            "username": "user",
        }

    monkeypatch.setattr(psutil, "process_iter", lambda attrs: [FakeProcess()])

    assert get_running_processes() == [{
        "pid": 123,
        "name": "example.exe",
        "username": "user",
    }]


def test_process_inspector_handles_inaccessible_processes(monkeypatch):
    class FakeProcess:
        @property
        def info(self):
            raise psutil.AccessDenied(pid=123)

    monkeypatch.setattr(psutil, "process_iter", lambda attrs: [FakeProcess()])

    assert get_running_processes() == []


def test_network_inspector_returns_listening_ports(monkeypatch):
    class FakeAddress:
        ip = "127.0.0.1"
        port = 8080

    class FakeConnection:
        status = psutil.CONN_LISTEN
        laddr = FakeAddress()
        pid = 123

    class FakeProcess:
        def name(self):
            return "example.exe"

    monkeypatch.setattr(psutil, "net_connections", lambda kind: [FakeConnection()])
    monkeypatch.setattr(psutil, "Process", lambda pid: FakeProcess())

    assert get_listening_ports() == [{
        "address": "127.0.0.1",
        "port": 8080,
        "pid": 123,
        "process_name": "example.exe",
    }]


def test_network_inspector_ignores_non_listening_connections(monkeypatch):
    class FakeAddress:
        ip = "127.0.0.1"
        port = 8080

    class FakeConnection:
        status = psutil.CONN_ESTABLISHED
        laddr = FakeAddress()
        pid = 123

    monkeypatch.setattr(psutil, "net_connections", lambda kind: [FakeConnection()])

    assert get_listening_ports() == []


def test_network_inspector_sorts_ports(monkeypatch):
    class FakeAddress:
        def __init__(self, port):
            self.ip = "127.0.0.1"
            self.port = port

    class FakeConnection:
        status = psutil.CONN_LISTEN
        pid = None

        def __init__(self, port):
            self.laddr = FakeAddress(port)

    monkeypatch.setattr(
        psutil,
        "net_connections",
        lambda kind: [FakeConnection(9000), FakeConnection(443)],
    )

    ports = get_listening_ports()

    assert [item["port"] for item in ports] == [443, 9000]


def test_udp_inspector_returns_bound_endpoints(monkeypatch):
    class FakeAddress:
        ip = "0.0.0.0"
        port = 5353

    class FakeConnection:
        laddr = FakeAddress()
        pid = 123

    class FakeProcess:
        def name(self):
            return "mdns.exe"

    monkeypatch.setattr(
        psutil,
        "net_connections",
        lambda kind: [FakeConnection()] if kind == "udp" else [],
    )
    monkeypatch.setattr(psutil, "Process", lambda pid: FakeProcess())

    assert get_udp_endpoints() == [{
        "address": "0.0.0.0",
        "port": 5353,
        "pid": 123,
        "process_name": "mdns.exe",
        "endpoint_type": "udp_bound_socket",
    }]


def test_udp_inspector_deduplicates_and_sorts_endpoints(monkeypatch):
    class FakeAddress:
        def __init__(self, address, port):
            self.ip = address
            self.port = port

    class FakeConnection:
        pid = 321

        def __init__(self, address, port):
            self.laddr = FakeAddress(address, port)

    monkeypatch.setattr(
        psutil,
        "net_connections",
        lambda kind: [
            FakeConnection("0.0.0.0", 5355),
            FakeConnection("127.0.0.1", 1900),
            FakeConnection("0.0.0.0", 5355),
        ] if kind == "udp" else [],
    )
    monkeypatch.setattr(psutil, "Process", lambda pid: type(
        "FakeProcess", (), {"name": lambda self: "example.exe"}
    )())

    endpoints = get_udp_endpoints()

    assert [(item["port"], item["address"]) for item in endpoints] == [
        (1900, "127.0.0.1"),
        (5355, "0.0.0.0"),
    ]


def test_udp_inspector_ignores_connections_without_local_address(monkeypatch):
    class FakeConnection:
        laddr = None
        pid = 123

    monkeypatch.setattr(
        psutil,
        "net_connections",
        lambda kind: [FakeConnection()] if kind == "udp" else [],
    )

    assert get_udp_endpoints() == []


def test_process_name_returns_unknown_without_pid():
    assert _get_process_name(None) == "Unknown"


def test_process_name_handles_inaccessible_process(monkeypatch):
    def inaccessible_process(pid):
        raise psutil.AccessDenied(pid=pid)

    monkeypatch.setattr(psutil, "Process", inaccessible_process)

    assert _get_process_name(123) == "Unknown"


def test_process_inspector_skips_zombie_processes(monkeypatch):
    class ZombieProcess:
        @property
        def info(self):
            raise psutil.ZombieProcess(pid=456)

    monkeypatch.setattr(
        psutil,
        "process_iter",
        lambda attrs: [ZombieProcess()],
    )

    assert get_running_processes() == []


def test_process_inspector_reports_skipped_inventory_items(monkeypatch):
    class VisibleProcess:
        info = {
            "pid": 123,
            "name": "visible.exe",
            "username": "user",
        }

    class InaccessibleProcess:
        @property
        def info(self):
            raise psutil.AccessDenied(pid=456)

    monkeypatch.setattr(
        psutil,
        "process_iter",
        lambda attrs: [VisibleProcess(), InaccessibleProcess()],
    )

    processes, skipped_items = collect_running_processes()

    assert processes == [{
        "pid": 123,
        "name": "visible.exe",
        "username": "user",
    }]
    assert skipped_items == 1
