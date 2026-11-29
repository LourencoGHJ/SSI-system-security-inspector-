import json
import subprocess

from system_inspector import permissions_inspector


def make_process_result(stdout, returncode=0, stderr=""):
    return subprocess.CompletedProcess(
        args=["pwsh.exe"],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def successful_acl(path, rights_value=2):
    return {
        "path": path,
        "owner": "NT AUTHORITY\\SYSTEM",
        "status": "success",
        "access_rules": [
            {
                "identity": "BUILTIN\\Users",
                "identity_sid": "S-1-5-32-545",
                "rights_value": rights_value,
                "access_type": "Allow",
                "is_inherited": False,
                "inheritance_flags": "None",
                "propagation_flags": "None",
            }
        ],
    }


def configure_powershell(monkeypatch):
    monkeypatch.setattr(
        permissions_inspector.shutil,
        "which",
        lambda name: f"C:\\Tools\\{name}",
    )


def test_collects_multiple_paths_with_one_powershell_process(monkeypatch):
    configure_powershell(monkeypatch)
    paths = [r"C:\Program Files\Vendor", r"C:\Program Files\Vendor\svc.exe"]
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        payload = [
            successful_acl(paths[0], rights_value=2),
            successful_acl(paths[1], rights_value=4),
        ]
        return make_process_result(json.dumps(payload))

    monkeypatch.setattr(permissions_inspector.subprocess, "run", fake_run)

    results = permissions_inspector.get_paths_permissions(paths)

    assert len(calls) == 1
    command, kwargs = calls[0]
    assert command[0].endswith("pwsh.exe")
    assert command[-1] == permissions_inspector._ACL_BATCH_SCRIPT
    assert "Get-Acl -LiteralPath $path" in command[-1]
    assert "item_type = $(if ($item.PSIsContainer)" in command[-1]
    assert "[System.IO.FileAttributes]::ReparsePoint" in command[-1]
    assert "$_.CategoryInfo.Category -eq 'ObjectNotFound'" in command[-1]
    assert "[System.IO.DriveType]::Network" in command[-1]
    assert command[-1].index("[System.IO.DriveType]::Network") < command[-1].index(
        "Get-Acl -LiteralPath $path"
    )
    assert kwargs["timeout"] == permissions_inspector._BATCH_TIMEOUT_SECONDS
    assert json.loads(kwargs["env"]["SSI_TARGET_PATHS_JSON"]) == paths
    assert results[paths[0]]["status"] == "success"
    assert results[paths[1]]["access_rules"][0]["rights_value"] == 4


def test_keeps_one_path_error_separate_from_successful_batch_items(monkeypatch):
    configure_powershell(monkeypatch)
    paths = [r"C:\Restricted\folder", r"C:\Accessible\service.exe"]

    def fake_run(command, **kwargs):
        payload = [
            {
                "path": paths[0],
                "status": "error",
                "error": "Access denied.",
            },
            successful_acl(paths[1]),
        ]
        return make_process_result(json.dumps(payload))

    monkeypatch.setattr(permissions_inspector.subprocess, "run", fake_run)

    results = permissions_inspector.get_paths_permissions(paths)

    assert results[paths[0]]["status"] == "error"
    assert results[paths[0]]["error"] == "Access denied."
    assert results[paths[1]]["status"] == "success"


def test_accepts_single_object_json_response(monkeypatch):
    configure_powershell(monkeypatch)
    path = r"C:\Example\service.exe"
    monkeypatch.setattr(
        permissions_inspector.subprocess,
        "run",
        lambda *args, **kwargs: make_process_result(
            json.dumps(successful_acl(path))
        ),
    )

    result = permissions_inspector.get_paths_permissions([path])

    assert result[path]["status"] == "success"


def test_marks_missing_powershell_results_as_errors(monkeypatch):
    configure_powershell(monkeypatch)
    paths = [r"C:\One\service.exe", r"C:\Two\service.exe"]
    monkeypatch.setattr(
        permissions_inspector.subprocess,
        "run",
        lambda *args, **kwargs: make_process_result("[]"),
    )

    results = permissions_inspector.get_paths_permissions(paths)

    assert all(results[path]["status"] == "error" for path in paths)
    assert all(
        results[path]["error"] == "PowerShell did not return this ACL result."
        for path in paths
    )


def test_handles_invalid_json_from_powershell(monkeypatch):
    configure_powershell(monkeypatch)
    monkeypatch.setattr(
        permissions_inspector.subprocess,
        "run",
        lambda *args, **kwargs: make_process_result("not-json"),
    )

    result = permissions_inspector.get_paths_permissions([r"C:\Test"])

    assert result[r"C:\Test"]["status"] == "error"
    assert result[r"C:\Test"]["error"] == (
        "Invalid JSON returned by PowerShell."
    )


def test_handles_powershell_nonzero_exit(monkeypatch):
    configure_powershell(monkeypatch)
    monkeypatch.setattr(
        permissions_inspector.subprocess,
        "run",
        lambda *args, **kwargs: make_process_result(
            "",
            returncode=1,
            stderr="Module unavailable.",
        ),
    )

    result = permissions_inspector.get_paths_permissions([r"C:\Test"])

    assert result[r"C:\Test"]["status"] == "error"
    assert result[r"C:\Test"]["error"] == "Module unavailable."


def test_handles_powershell_timeout_per_path(monkeypatch):
    configure_powershell(monkeypatch)

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    monkeypatch.setattr(permissions_inspector.subprocess, "run", timeout)
    paths = [r"C:\One", r"C:\Two"]

    results = permissions_inspector.get_paths_permissions(paths)

    assert all(results[path]["status"] == "error" for path in paths)
    assert all("timed out" in results[path]["error"].lower() for path in paths)


def test_handles_missing_powershell_executable(monkeypatch):
    monkeypatch.setattr(
        permissions_inspector.shutil,
        "which",
        lambda name: None,
    )

    def missing_executable(*args, **kwargs):
        raise FileNotFoundError("powershell.exe not found")

    monkeypatch.setattr(
        permissions_inspector.subprocess,
        "run",
        missing_executable,
    )
    result = permissions_inspector.get_paths_permissions([r"C:\Test"])

    assert result[r"C:\Test"]["status"] == "error"
    assert result[r"C:\Test"]["error"] == "powershell.exe not found"


def test_chunks_large_path_lists_to_bounded_process_count(monkeypatch):
    configure_powershell(monkeypatch)
    paths = [fr"C:\Services\service-{index}.exe" for index in range(130)]
    calls = []

    def fake_run(command, **kwargs):
        batch = json.loads(kwargs["env"]["SSI_TARGET_PATHS_JSON"])
        calls.append(batch)
        return make_process_result(
            json.dumps([successful_acl(path) for path in batch])
        )

    monkeypatch.setattr(permissions_inspector.subprocess, "run", fake_run)

    results = permissions_inspector.get_paths_permissions(paths)

    assert len(calls) == 3
    assert [len(batch) for batch in calls] == [64, 64, 2]
    assert len(results) == 130
    assert all(result["status"] == "success" for result in results.values())


def test_deduplicates_paths_before_batching(monkeypatch):
    configure_powershell(monkeypatch)
    calls = []

    def fake_run(command, **kwargs):
        batch = json.loads(kwargs["env"]["SSI_TARGET_PATHS_JSON"])
        calls.append(batch)
        return make_process_result(json.dumps([successful_acl(p) for p in batch]))

    monkeypatch.setattr(permissions_inspector.subprocess, "run", fake_run)
    path = r"C:\Example\service.exe"

    result = permissions_inspector.get_paths_permissions([path, path, path])

    assert calls == [[path]]
    assert list(result) == [path]


def test_empty_path_list_does_not_start_powershell(monkeypatch):
    def unexpected_run(*args, **kwargs):
        raise AssertionError("PowerShell must not run for an empty path list.")

    monkeypatch.setattr(
        permissions_inspector.subprocess,
        "run",
        unexpected_run,
    )

    assert permissions_inspector.get_paths_permissions([]) == {}


def test_single_path_compatibility_wrappers_use_batch_collector(monkeypatch):
    path = r"C:\Example\service.exe"
    calls = []

    def fake_batch(paths):
        calls.append(paths)
        return {path: successful_acl(path)}

    monkeypatch.setattr(
        permissions_inspector,
        "get_paths_permissions",
        fake_batch,
    )

    directory_result = permissions_inspector.get_directory_permissions(path)
    file_result = permissions_inspector.get_file_permissions(path)

    assert calls == [[path], [path]]
    assert directory_result["status"] == "success"
    assert file_result["status"] == "success"


def test_normalizes_signed_rights_masks_to_unsigned_32_bit_values(monkeypatch):
    configure_powershell(monkeypatch)
    path = r"C:\Example\service.exe"
    payload = successful_acl(path, rights_value=-2147483648)
    monkeypatch.setattr(
        permissions_inspector.subprocess,
        "run",
        lambda *args, **kwargs: make_process_result(json.dumps(payload)),
    )

    result = permissions_inspector.get_paths_permissions([path])

    assert result[path]["access_rules"][0]["rights_value"] == 0x80000000


def test_rejects_invalid_access_rules_and_rights_values(monkeypatch):
    configure_powershell(monkeypatch)
    path = r"C:\Example\service.exe"
    payload = successful_acl(path, rights_value="invalid")
    monkeypatch.setattr(
        permissions_inspector.subprocess,
        "run",
        lambda *args, **kwargs: make_process_result(json.dumps(payload)),
    )

    result = permissions_inspector.get_paths_permissions([path])

    assert result[path]["status"] == "error"
    assert result[path]["error"] == "Invalid ACL rights value."


def test_rejects_non_object_batch_items(monkeypatch):
    configure_powershell(monkeypatch)
    path = r"C:\Example\service.exe"
    monkeypatch.setattr(
        permissions_inspector.subprocess,
        "run",
        lambda *args, **kwargs: make_process_result(json.dumps([None])),
    )

    result = permissions_inspector.get_paths_permissions([path])

    assert result[path]["status"] == "error"
    assert result[path]["error"] == "PowerShell did not return this ACL result."


def test_splits_batches_by_environment_payload_size(monkeypatch):
    configure_powershell(monkeypatch)
    prefix = "C:\\" + ("x" * 1500)
    paths = [f"{prefix}-{index}" for index in range(12)]
    calls = []

    def fake_run(command, **kwargs):
        batch_json = kwargs["env"]["SSI_TARGET_PATHS_JSON"]
        batch = json.loads(batch_json)
        calls.append(batch)
        return make_process_result(json.dumps([successful_acl(path) for path in batch]))

    monkeypatch.setattr(permissions_inspector.subprocess, "run", fake_run)
    results = permissions_inspector.get_paths_permissions(paths)

    assert len(calls) > 1
    assert all(
        len(json.dumps(batch, ensure_ascii=True, separators=(",", ":")))
        <= permissions_inspector._MAX_BATCH_PAYLOAD_CHARS
        for batch in calls
    )
    assert len(results) == len(paths)
    assert all(result["status"] == "success" for result in results.values())


def test_marks_single_oversized_path_as_error_without_running_powershell(monkeypatch):
    path = "C:\\" + ("x" * 17000)

    def unexpected_run(*args, **kwargs):
        raise AssertionError("PowerShell must not receive oversized payloads.")

    monkeypatch.setattr(permissions_inspector.subprocess, "run", unexpected_run)
    result = permissions_inspector.get_paths_permissions([path])

    assert result[path]["status"] == "error"
    assert result[path]["error"] == (
        "ACL target path exceeds the supported batch payload size."
    )



def test_normalizes_not_found_acl_result_without_promoting_it_to_error(
    monkeypatch,
):
    configure_powershell(monkeypatch)
    path = r"C:\Program.exe"
    monkeypatch.setattr(
        permissions_inspector.subprocess,
        "run",
        lambda *args, **kwargs: make_process_result(json.dumps({
            "path": path,
            "status": "not_found",
        })),
    )

    result = permissions_inspector.get_paths_permissions([path])

    assert result[path] == {"path": path, "status": "not_found"}
