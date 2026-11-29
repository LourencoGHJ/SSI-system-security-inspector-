"""Local read-only web dashboard for System Security Inspector."""

from __future__ import annotations

import copy
import ipaddress
import json
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from system_inspector.report_generator import collect_report

STATIC_DIR = Path(__file__).parent / "static"
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/assets/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/assets/app.js": ("app.js", "text/javascript; charset=utf-8"),
}


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _iso_timestamp(value: datetime) -> str:
    return value.isoformat(timespec="seconds")


def _safe_count(value: Any) -> int:
    return len(value) if isinstance(value, list) else 0


def _permission_summary(items: Any) -> dict[str, int]:
    checks = items if isinstance(items, list) else []
    summary = {
        "total": len(checks),
        "successful": 0,
        "inconclusive": 0,
        "potential_write_aces": 0,
        "privileged_write_aces": 0,
        "deny_write_aces": 0,
        "unresolved_write_aces": 0,
    }

    for item in checks:
        if not isinstance(item, dict):
            summary["inconclusive"] += 1
            continue

        analysis = item.get("analysis")
        assessment_inconclusive = (
            isinstance(analysis, dict)
            and analysis.get("assessment") == "inconclusive"
        )
        if (
            str(item.get("status", "")).lower() == "success"
            and not assessment_inconclusive
        ):
            summary["successful"] += 1
        else:
            summary["inconclusive"] += 1

        if not isinstance(analysis, dict):
            continue

        for key in (
            "potential_write_aces",
            "privileged_write_aces",
            "deny_write_aces",
            "unresolved_write_aces",
        ):
            summary[key] += _safe_count(analysis.get(key))

    return summary


def _collection_summary(items: Any) -> dict[str, int]:
    """Summarize source collection outcomes without treating unsupported as errors."""
    sources = items if isinstance(items, dict) else {}
    summary = {
        "total": len(sources),
        "successful": 0,
        "partial": 0,
        "errors": 0,
        "skipped": 0,
        "unsupported": 0,
    }
    for result in sources.values():
        status = (
            str(result.get("status", "unknown")).lower()
            if isinstance(result, dict)
            else "unknown"
        )
        if status == "success" and result.get("partial") is True:
            summary["partial"] += 1
        elif status == "success":
            summary["successful"] += 1
        elif status == "error":
            summary["errors"] += 1
        elif status == "skipped":
            summary["skipped"] += 1
        elif status == "unsupported":
            summary["unsupported"] += 1
        else:
            summary["errors"] += 1
    return summary


def build_dashboard_summary(report: dict[str, Any]) -> dict[str, Any]:
    """Build compact dashboard counters from a full inspection report."""
    system = report.get("system")
    system = system if isinstance(system, dict) else {}

    listeners = report.get("listening_ports")
    listeners = listeners if isinstance(listeners, list) else []
    udp_endpoints = report.get("udp_endpoints")
    udp_endpoints = udp_endpoints if isinstance(udp_endpoints, list) else []
    firewall = report.get("firewall")
    firewall = firewall if isinstance(firewall, dict) else {}
    firewall_profiles = firewall.get("profiles")
    firewall_profiles = firewall_profiles if isinstance(firewall_profiles, list) else []
    network_profiles = firewall.get("network_profiles")
    network_profiles = network_profiles if isinstance(network_profiles, list) else []
    inbound_allow_rules = firewall.get("inbound_allow_rules")
    inbound_allow_rules = inbound_allow_rules if isinstance(inbound_allow_rules, list) else []
    processes = report.get("processes")
    processes = processes if isinstance(processes, list) else []
    services = report.get("services")
    services = services if isinstance(services, list) else []
    findings = report.get("security_findings")
    findings = findings if isinstance(findings, list) else []
    path_assessments = report.get("service_path_assessments")
    path_assessments = (
        path_assessments if isinstance(path_assessments, list) else []
    )
    path_assessment_summary = {
        "total": len(path_assessments),
        "potential": sum(
            1 for item in path_assessments
            if isinstance(item, dict)
            and item.get("status") == "exploitability_potential"
        ),
        "not_observed": sum(
            1 for item in path_assessments
            if isinstance(item, dict)
            and item.get("status") == "exploitability_not_observed"
        ),
        "inconclusive": sum(
            1 for item in path_assessments
            if isinstance(item, dict) and item.get("status") == "inconclusive"
        ),
    }

    running_services = sum(
        1
        for service in services
        if isinstance(service, dict)
        and str(service.get("status", "")).lower() == "running"
    )
    wildcard_listeners = sum(
        1
        for listener in listeners
        if isinstance(listener, dict)
        and listener.get("address") in {"0.0.0.0", "::"}
    )

    wildcard_udp_endpoints = sum(
        1
        for endpoint in udp_endpoints
        if isinstance(endpoint, dict)
        and endpoint.get("address") in {"0.0.0.0", "::"}
    )
    firewall_profiles_enabled = sum(
        1
        for profile in firewall_profiles
        if isinstance(profile, dict) and profile.get("enabled") is True
    )
    active_network_categories = sorted({
        str(profile.get("network_category"))
        for profile in network_profiles
        if isinstance(profile, dict) and profile.get("network_category")
    })

    severity_counts: dict[str, int] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        severity = str(finding.get("severity", "unknown")).lower()
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

    return {
        "hostname": system.get("hostname", "Unknown"),
        "platform": system.get("operating_system", "Unknown"),
        "collection": _collection_summary(report.get("collection_status")),
        "processes_total": len(processes),
        "listening_ports_total": len(listeners),
        "wildcard_listeners": wildcard_listeners,
        "udp_endpoints_total": len(udp_endpoints),
        "wildcard_udp_endpoints": wildcard_udp_endpoints,
        "firewall_profiles_total": len(firewall_profiles),
        "firewall_profiles_enabled": firewall_profiles_enabled,
        "active_network_profiles": len(network_profiles),
        "active_network_categories": active_network_categories,
        "inbound_allow_rules_total": len(inbound_allow_rules),
        "firewall_rule_correlation": (
            firewall.get("rule_correlation", {}).get("status", "unavailable")
            if isinstance(firewall.get("rule_correlation"), dict)
            else "unavailable"
        ),
        "services_total": len(services),
        "services_running": running_services,
        "findings_total": len(findings),
        "findings_by_severity": severity_counts,
        "directory_acl": _permission_summary(
            report.get("service_directory_permissions")
        ),
        "file_acl": _permission_summary(
            report.get("service_file_permissions")
        ),
        "service_path_assessment": path_assessment_summary,
    }


class DashboardState:
    """Owns the latest report and runs scans in a single background worker."""

    def __init__(
        self,
        interval_seconds: int = 60,
        scanner: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        if interval_seconds < 15:
            raise ValueError("The dashboard scan interval must be at least 15 seconds.")

        self.interval_seconds = interval_seconds
        self._scanner = scanner or collect_report
        self._lock = threading.Lock()
        self._wake_event = threading.Event()
        self._stop_event = threading.Event()
        self._worker: threading.Thread | None = None
        self._state: dict[str, Any] = {
            "scan_status": "starting",
            "scan_version": 0,
            "last_scan_started_at": None,
            "last_scan_completed_at": None,
            "last_success_at": None,
            "next_scan_at": None,
            "scan_duration_ms": None,
            "last_error": None,
            "interval_seconds": interval_seconds,
            "summary": {},
            "report": None,
        }

    def start(self) -> None:
        """Start the worker and request the initial inspection."""
        if self._worker and self._worker.is_alive():
            return

        self._stop_event.clear()
        self._wake_event.set()
        self._worker = threading.Thread(
            target=self._run,
            name="ssi-dashboard-scanner",
            daemon=True,
        )
        self._worker.start()

    def stop(self) -> None:
        """Stop the background worker without interrupting an active scan."""
        self._stop_event.set()
        self._wake_event.set()
        if self._worker and self._worker.is_alive():
            self._worker.join(timeout=2)

    def request_scan(self) -> bool:
        """Queue one scan unless another scan is queued or already running."""
        with self._lock:
            if self._state["scan_status"] in {"queued", "running"}:
                return False
            self._state["scan_status"] = "queued"
            self._wake_event.set()
            return True

    def public_state(self) -> dict[str, Any]:
        """Return metadata only; the full report is served separately."""
        with self._lock:
            return {
                key: copy.deepcopy(value)
                for key, value in self._state.items()
                if key != "report"
            }

    def report(self) -> dict[str, Any] | None:
        """Return a defensive copy of the latest successful report."""
        with self._lock:
            return copy.deepcopy(self._state["report"])

    def _run(self) -> None:
        while not self._stop_event.is_set():
            # A timeout starts the next scheduled scan; a set event starts an
            # on-demand scan. Both paths use this single worker, so scans never
            # overlap.
            self._wake_event.wait(timeout=self.interval_seconds)
            self._wake_event.clear()

            if self._stop_event.is_set():
                break

            started = _utc_now()
            timer = time.perf_counter()
            with self._lock:
                self._state["scan_status"] = "running"
                self._state["last_scan_started_at"] = _iso_timestamp(started)
                self._state["last_error"] = None

            try:
                report = self._scanner()
                if not isinstance(report, dict):
                    raise TypeError("The scanner did not return a report object.")
                summary = build_dashboard_summary(report)
            except Exception as error:
                finished = _utc_now()
                duration_ms = round((time.perf_counter() - timer) * 1000, 2)
                with self._lock:
                    self._state["scan_status"] = "error"
                    self._state["last_scan_completed_at"] = _iso_timestamp(finished)
                    self._state["scan_duration_ms"] = duration_ms
                    self._state["last_error"] = str(error)
                    self._state["next_scan_at"] = _iso_timestamp(
                        finished + timedelta(seconds=self.interval_seconds)
                    )
            else:
                finished = _utc_now()
                duration_ms = round((time.perf_counter() - timer) * 1000, 2)
                with self._lock:
                    self._state["scan_status"] = "ready"
                    self._state["scan_version"] += 1
                    self._state["last_scan_completed_at"] = _iso_timestamp(finished)
                    self._state["last_success_at"] = _iso_timestamp(finished)
                    self._state["scan_duration_ms"] = duration_ms
                    self._state["last_error"] = None
                    self._state["summary"] = summary
                    self._state["report"] = report
                    self._state["next_scan_at"] = _iso_timestamp(
                        finished + timedelta(seconds=self.interval_seconds)
                    )


class DashboardHTTPServer(ThreadingHTTPServer):
    """Threaded HTTP server bound to the local machine only."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        state: DashboardState,
    ) -> None:
        self.state = state
        super().__init__(server_address, DashboardRequestHandler)


class DashboardRequestHandler(BaseHTTPRequestHandler):
    """Serve the dashboard assets and read-only JSON endpoints."""

    server: DashboardHTTPServer
    server_version = "SSI-Dashboard"

    def _headers(self, content_type: str, length: int) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; img-src 'self' data:; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'",
        )

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
    ) -> None:
        self.send_response(status)
        self._headers(content_type, len(body))
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                # Browser refreshes and closed tabs may disconnect between
                # request handling and response delivery.
                return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _valid_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return False

        try:
            parsed = urlsplit(origin)
        except ValueError:
            return False

        request_host = self.headers.get("Host", "").lower()
        origin_host = (parsed.netloc or "").lower()
        return (
            parsed.scheme == "http"
            and parsed.username is None
            and parsed.password is None
            and parsed.hostname in {"127.0.0.1", "localhost"}
            and origin_host == request_host
        )

    def do_GET(self) -> None:
        path = urlsplit(self.path).path

        if path in STATIC_FILES:
            filename, content_type = STATIC_FILES[path]
            try:
                body = (STATIC_DIR / filename).read_bytes()
            except OSError:
                self._send_json(500, {"error": "Dashboard asset unavailable."})
                return
            self._send_bytes(200, body, content_type)
            return

        if path == "/healthz":
            state = self.server.state.public_state()
            self._send_json(
                200,
                {
                    "ok": True,
                    "scan_status": state["scan_status"],
                    "scan_version": state["scan_version"],
                },
            )
            return

        if path == "/api/state":
            self._send_json(200, self.server.state.public_state())
            return

        if path == "/api/report":
            report = self.server.state.report()
            if report is None:
                self._send_json(503, {"error": "The first scan has not completed."})
                return
            self._send_json(200, report)
            return

        self._send_json(404, {"error": "Not found."})

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        if path != "/api/scan":
            self._send_json(404, {"error": "Not found."})
            return

        if not self._valid_origin():
            self._send_json(403, {"error": "Origin not allowed."})
            return

        accepted = self.server.state.request_scan()
        if accepted:
            self._send_json(202, {"accepted": True, "message": "Scan queued."})
        else:
            self._send_json(
                409,
                {"accepted": False, "message": "A scan is already running."},
            )

    def log_message(self, format_string: str, *args: Any) -> None:
        """Keep routine polling requests out of the console."""
        return


def create_dashboard_server(
    host: str,
    port: int,
    state: DashboardState,
) -> DashboardHTTPServer:
    """Create the local-only dashboard server."""
    try:
        address = ipaddress.ip_address(host)
        is_loopback = address.version == 4 and address.is_loopback
    except ValueError:
        is_loopback = host.lower() == "localhost"

    if not is_loopback:
        raise ValueError(
            "SSI dashboard can only bind to a loopback address "
            "(127.0.0.1 or localhost)."
        )

    return DashboardHTTPServer((host, port), state)


def run_dashboard(port: int = 8765, interval_seconds: int = 60) -> None:
    """Run the local dashboard until the user presses Ctrl+C."""
    state = DashboardState(interval_seconds=interval_seconds)
    server = create_dashboard_server("127.0.0.1", port, state)
    state.start()

    print(f"SSI Dashboard: http://127.0.0.1:{server.server_port}")
    print(f"Read-only inspection; next automatic scan is scheduled {interval_seconds} seconds after each completed scan.")
    print("Press Ctrl+C to stop.")

    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\nStopping SSI dashboard...")
    finally:
        state.stop()
        server.server_close()
