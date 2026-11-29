"""Collect TCP listeners and UDP-bound socket endpoints."""

import psutil


def _get_process_name(pid: int | None) -> str:
    """Return a process name when its PID is available."""
    if pid is None:
        return "Unknown"

    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return "Unknown"


def get_listening_ports() -> list[dict[str, str | int | None]]:
    """Return TCP sockets in the listening state."""
    ports = []

    for connection in psutil.net_connections(kind="tcp"):
        if connection.status != psutil.CONN_LISTEN or not connection.laddr:
            continue

        pid = connection.pid
        ports.append({
            "address": connection.laddr.ip,
            "port": connection.laddr.port,
            "pid": pid,
            "process_name": _get_process_name(pid),
        })

    return sorted(
        ports,
        key=lambda item: (
            item["port"],
            item["address"],
            item["pid"] if item["pid"] is not None else -1,
        ),
    )


def get_udp_endpoints() -> list[dict[str, str | int | None]]:
    """Return UDP sockets bound to local addresses.

    UDP has no TCP-like LISTEN state. These records are bound endpoints,
    not proof that a process accepts remote datagrams or is reachable.
    """
    endpoints = []
    seen = set()

    for connection in psutil.net_connections(kind="udp"):
        if not connection.laddr:
            continue

        pid = connection.pid
        address = connection.laddr.ip
        port = connection.laddr.port
        key = (address, port, pid)

        if key in seen:
            continue
        seen.add(key)

        endpoints.append({
            "address": address,
            "port": port,
            "pid": pid,
            "process_name": _get_process_name(pid),
            "endpoint_type": "udp_bound_socket",
        })

    return sorted(
        endpoints,
        key=lambda item: (
            item["port"],
            item["address"],
            item["pid"] if item["pid"] is not None else -1,
        ),
    )
