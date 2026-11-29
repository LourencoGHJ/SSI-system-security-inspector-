import psutil


def collect_windows_services() -> tuple[list[dict[str, str | int | None]], int]:
    """Return Windows services and the count skipped during inspection."""
    services = []
    skipped_items = 0
    service_iterator = getattr(psutil, "win_service_iter", None)

    if not callable(service_iterator):
        return services, skipped_items

    for service in service_iterator():
        try:
            services.append({
                "name": service.name(),
                "display_name": service.display_name(),
                "status": service.status(),
                "start_type": service.start_type(),
                "username": service.username(),
                "pid": service.pid(),
                "binary_path": service.binpath(),
            })

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            FileNotFoundError,
        ):
            skipped_items += 1

    return (
        sorted(services, key=lambda item: item["name"].lower()),
        skipped_items,
    )


def get_windows_services() -> list[dict[str, str | int | None]]:
    """Return basic information about Windows services."""
    services, _ = collect_windows_services()
    return services
