import psutil


def collect_running_processes() -> tuple[list[dict[str, str | int]], int]:
    """Return visible processes and the count skipped during inspection."""
    processes = []
    skipped_items = 0

    for process in psutil.process_iter(["pid", "name", "username"]):
        try:
            info = process.info
            processes.append(
                {
                    "pid": info["pid"],
                    "name": info["name"] or "Unknown",
                    "username": info["username"] or "Unknown",
                }
            )
        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess,
        ):
            skipped_items += 1

    return processes, skipped_items


def get_running_processes() -> list[dict[str, str | int]]:
    """Return basic information about running processes."""
    processes, _ = collect_running_processes()
    return processes
