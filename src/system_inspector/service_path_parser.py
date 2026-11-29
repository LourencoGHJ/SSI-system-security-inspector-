"""Conservative Windows service executable path extraction."""

import ntpath
import re

QUOTED_EXECUTABLE_PATTERN = re.compile(
    r'^\s*"(?P<executable>[^"]+\.exe)"(?:\s|$)',
    re.IGNORECASE,
)

UNQUOTED_EXECUTABLE_PATTERN = re.compile(
    r"^\s*(?P<executable>\S+\.exe)(?:\s|$)",
    re.IGNORECASE,
)


def _is_local_absolute_path(path: str) -> bool:
    """Accept drive-rooted paths, not UNC or device-namespace paths."""
    drive, tail = ntpath.splitdrive(path)
    return (
        len(drive) == 2
        and drive[1] == ":"
        and drive[0].isalpha()
        and tail.startswith(("\\", "/"))
        and ntpath.isabs(path)
    )


def get_service_executable_path(binary_path: str) -> str | None:
    """Return a local executable path only when it is unambiguous."""

    if not isinstance(binary_path, str):
        return None

    value = binary_path.strip()

    # Reject actual NUL characters before parsing or passing paths to Windows.
    if not value or "\x00" in value:
        return None

    quoted_match = QUOTED_EXECUTABLE_PATTERN.match(value)

    if quoted_match:
        executable_path = quoted_match.group("executable")
    else:
        unquoted_match = UNQUOTED_EXECUTABLE_PATTERN.match(value)

        if not unquoted_match:
            return None

        executable_path = unquoted_match.group("executable")

    if "%" in executable_path or not _is_local_absolute_path(executable_path):
        return None

    return executable_path


def get_service_executable_directory(binary_path: str) -> str | None:
    """Return the executable directory only when its path is unambiguous."""

    executable_path = get_service_executable_path(binary_path)

    if executable_path is None:
        return None

    directory = ntpath.dirname(executable_path)

    return directory or None
