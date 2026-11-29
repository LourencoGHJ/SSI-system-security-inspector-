import ntpath

from system_inspector import service_path_assessment_inspector as inspector


def acl_result(
    path,
    *,
    item_type="directory",
    rights_value=1,
    identity="BUILTIN\\Users",
    identity_sid="S-1-5-32-545",
    propagation_flags="None",
):
    return {
        "path": path,
        "status": "success",
        "item_type": item_type,
        "owner": "NT AUTHORITY\\SYSTEM",
        "access_rules": [{
            "identity": identity,
            "identity_sid": identity_sid,
            "rights_value": rights_value,
            "access_type": "Allow",
            "is_inherited": False,
            "inheritance_flags": "None",
            "propagation_flags": propagation_flags,
        }],
    }


def not_found(path):
    return {"path": path, "status": "not_found"}


def vgc_service():
    return {
        "name": "vgc",
        "display_name": "vgc",
        "binary_path": r"C:\Program Files\Riot Vanguard\vgc.exe",
        "username": "LocalSystem",
        "start_type": "manual",
        "status": "stopped",
    }


def safe_vgc_acls(paths):
    results = {}
    for path in paths:
        normalized = ntpath.normcase(ntpath.normpath(path))
        if normalized in {
            r"c:\program.exe",
            r"c:\program files\riot.exe",
        }:
            results[path] = not_found(path)
        elif normalized == r"c:\program files\riot vanguard\vgc.exe":
            results[path] = acl_result(path, item_type="file")
        else:
            results[path] = acl_result(
                path,
                item_type="directory",
                rights_value=0x10000000,
                identity="NT AUTHORITY\\SYSTEM",
                identity_sid="S-1-5-18",
            )
    return results


def test_extracts_truncated_candidates_without_resolving_or_executing_them():
    details = inspector.get_unquoted_executable_details(
        r"C:\Program Files\Riot Vanguard\vgc.exe"
    )

    assert details == {
        "executable_path": r"C:\Program Files\Riot Vanguard\vgc.exe",
        "candidate_paths": [
            r"C:\Program.exe",
            r"C:\Program Files\Riot.exe",
        ],
    }


def test_extracts_candidates_before_arguments_and_ignores_argument_spaces():
    details = inspector.get_unquoted_executable_details(
        r'C:\Program Files\Vendor App\service.exe --config "C:\App Data\config.json"'
    )

    assert details["candidate_paths"] == [
        r"C:\Program.exe",
        r"C:\Program Files\Vendor.exe",
    ]
    assert details["executable_path"] == r"C:\Program Files\Vendor App\service.exe"


def test_rejects_quoted_relative_unc_device_and_environment_paths():
    invalid_paths = [
        '"C:\\Program Files\\Vendor\\service.exe"',
        r"C:\Program Files\..\Vendor\service.exe",
        r"\\server\share path\service.exe",
        r"\\?\C:\Program Files\service.exe",
        r"%ProgramFiles%\Vendor\service.exe",
        r"C:Program Files\service.exe",
        r"C:\Program Files\service.dll",
        "C:\\Program Files\\service.exe\x00",
    ]

    for path in invalid_paths:
        assert inspector.get_unquoted_executable_details(path) is None


def test_assesses_vgc_like_case_as_not_observed_when_candidates_are_missing_and_acl_is_restricted(
    monkeypatch,
):
    calls = []

    def fake_collect(paths):
        calls.append(paths)
        return safe_vgc_acls(paths)

    monkeypatch.setattr(inspector, "get_paths_permissions", fake_collect)

    results = inspector.inspect_unquoted_service_paths([vgc_service()])

    assert len(calls) == 1
    assert len(results) == 1
    result = results[0]
    assert result["service_name"] == "vgc"
    assert result["status"] == "exploitability_not_observed"
    assert result["candidate_count"] == 2
    assert [candidate["exists"] for candidate in result["candidates"]] == [
        False,
        False,
    ]
    assert all(
        candidate["status"] == "exploitability_not_observed"
        for candidate in result["candidates"]
    )
    assert result["intended_executable"]["exists"] is True
    assert result["intended_executable"]["assessment"] == (
        "no_non_privileged_write_permissions_observed"
    )
    assert result["exploitability_confirmed"] is False
    assert result["effective_access_confirmed"] is False


def test_ignores_create_subdirectory_only_ace_for_missing_executable_candidate(
    monkeypatch,
):
    def fake_collect(paths):
        results = safe_vgc_acls(paths)
        results["C:\\"] = acl_result(
            "C:\\",
            item_type="directory",
            rights_value=0x00000004,
            identity="NT AUTHORITY\\Authenticated Users",
            identity_sid="S-1-5-11",
        )
        return results

    monkeypatch.setattr(inspector, "get_paths_permissions", fake_collect)

    result = inspector.inspect_unquoted_service_paths([vgc_service()])[0]
    first_candidate = result["candidates"][0]

    assert result["status"] == "exploitability_not_observed"
    assert first_candidate["status"] == "exploitability_not_observed"
    ignored = first_candidate["parent_directory_analysis"][
        "ignored_non_file_creation_aces"
    ]
    assert ignored[0]["identity_sid"] == "S-1-5-11"
    assert ignored[0]["rights_value"] == 0x00000004
    assert ignored[0]["rights_labels"] == [
        "FILE_ADD_SUBDIRECTORY (criar subdiretórios)"
    ]
    assert result["exploitability_confirmed"] is False


def test_marks_existing_candidate_with_non_privileged_file_write_as_potential(
    monkeypatch,
):
    def fake_collect(paths):
        results = safe_vgc_acls(paths)
        candidate = r"C:\Program.exe"
        results[candidate] = acl_result(
            candidate,
            item_type="file",
            rights_value=0x00000002,
        )
        return results

    monkeypatch.setattr(inspector, "get_paths_permissions", fake_collect)

    result = inspector.inspect_unquoted_service_paths([vgc_service()])[0]

    assert result["status"] == "exploitability_potential"
    assert result["candidates"][0]["exists"] is True
    assert result["candidates"][0]["status"] == "exploitability_potential"


def test_marks_missing_candidate_with_writable_parent_as_potential(monkeypatch):
    def fake_collect(paths):
        results = safe_vgc_acls(paths)
        root = "C:\\"
        results[root] = acl_result(
            root,
            item_type="directory",
            rights_value=0x00000002,
        )
        return results

    monkeypatch.setattr(inspector, "get_paths_permissions", fake_collect)

    result = inspector.inspect_unquoted_service_paths([vgc_service()])[0]

    assert result["status"] == "exploitability_potential"
    assert result["candidates"][0]["exists"] is False
    assert result["candidates"][0]["parent_directory_analysis"][
        "assessment"
    ] == "potential_write_permissions_detected"


def test_unresolved_write_identity_keeps_candidate_inconclusive(monkeypatch):
    def fake_collect(paths):
        results = safe_vgc_acls(paths)
        results["C:\\"] = acl_result(
            "C:\\",
            item_type="directory",
            rights_value=0x00000002,
            identity="Unresolved identity",
            identity_sid=None,
        )
        return results

    monkeypatch.setattr(inspector, "get_paths_permissions", fake_collect)

    result = inspector.inspect_unquoted_service_paths([vgc_service()])[0]

    assert result["status"] == "inconclusive"
    assert result["candidates"][0]["status"] == "inconclusive"


def test_access_denied_on_nearest_parent_is_inconclusive(monkeypatch):
    def fake_collect(paths):
        results = safe_vgc_acls(paths)
        results[r"C:\Program Files"] = {
            "path": r"C:\Program Files",
            "status": "error",
            "error": "Access denied.",
        }
        return results

    monkeypatch.setattr(inspector, "get_paths_permissions", fake_collect)

    result = inspector.inspect_unquoted_service_paths([vgc_service()])[0]

    assert result["status"] == "inconclusive"


def test_reparse_or_other_collector_errors_are_not_classified_as_safe(monkeypatch):
    def fake_collect(paths):
        return {
            path: {
                "path": path,
                "status": "error",
                "error": "Reparse-point path components are not inspected.",
            }
            for path in paths
        }

    monkeypatch.setattr(inspector, "get_paths_permissions", fake_collect)

    result = inspector.inspect_unquoted_service_paths([vgc_service()])[0]

    assert result["status"] == "inconclusive"
    assert all(
        candidate["status"] == "inconclusive"
        for candidate in result["candidates"]
    )


def test_malformed_quoted_service_path_is_inconclusive_without_acl_collection(
    monkeypatch,
):
    def unexpected_collection(paths):
        raise AssertionError("Unsupported paths must not be queried.")

    monkeypatch.setattr(inspector, "get_paths_permissions", unexpected_collection)
    service = {
        "name": "Malformed",
        "binary_path": '"C:\\Program Files\\Vendor\\service.exe',
    }

    result = inspector.inspect_unquoted_service_paths([service])[0]

    assert result["status"] == "inconclusive"
    assert result["candidate_count"] == 0


def test_ignores_correctly_quoted_paths_and_services_without_ambiguity(
    monkeypatch,
):
    def unexpected_collection(paths):
        raise AssertionError("No candidate paths should be queried.")

    monkeypatch.setattr(inspector, "get_paths_permissions", unexpected_collection)
    services = [
        {
            "name": "Quoted",
            "binary_path": '"C:\\Program Files\\Vendor\\service.exe" --run',
        },
        {
            "name": "NoSpaces",
            "binary_path": r"C:\Windows\System32\service.exe",
        },
    ]

    assert inspector.inspect_unquoted_service_paths(services) == []


def test_handles_empty_and_failed_acl_collection(monkeypatch):
    monkeypatch.setattr(
        inspector,
        "get_paths_permissions",
        lambda paths: {},
    )

    result = inspector.inspect_unquoted_service_paths([vgc_service()])[0]

    assert result["status"] == "inconclusive"
    assert all(
        candidate["status"] == "inconclusive"
        for candidate in result["candidates"]
    )
