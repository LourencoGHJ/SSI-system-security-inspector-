from system_inspector import service_permissions_inspector


def successful_acl(path="C:\\Example", owner="BUILTIN\\Administrators"):
    return {
        "path": path,
        "status": "success",
        "owner": owner,
        "access_rules": [],
    }


def test_batches_unique_directories_in_one_collection_call(monkeypatch):
    calls = []

    def fake_get_paths_permissions(paths):
        calls.append(paths)
        return {path: successful_acl(path) for path in paths}

    monkeypatch.setattr(
        service_permissions_inspector,
        "get_paths_permissions",
        fake_get_paths_permissions,
    )
    services = [
        {
            "name": "ServiceOne",
            "display_name": "Service One",
            "binary_path": '"C:\\Program Files\\Vendor\\one.exe"',
        },
        {
            "name": "ServiceTwo",
            "display_name": "Service Two",
            "binary_path": '"C:\\VendorB\\two.exe"',
        },
    ]

    results = service_permissions_inspector.inspect_service_permissions(services)

    assert len(calls) == 1
    assert calls[0] == ["C:\\Program Files\\Vendor", "C:\\VendorB"]
    assert len(results) == 2
    assert all(result["status"] == "success" for result in results)


def test_reuses_case_insensitive_duplicate_directories(monkeypatch):
    calls = []

    def fake_get_paths_permissions(paths):
        calls.append(paths)
        return {path: successful_acl(path) for path in paths}

    monkeypatch.setattr(
        service_permissions_inspector,
        "get_paths_permissions",
        fake_get_paths_permissions,
    )
    services = [
        {"name": "One", "binary_path": '"C:\\Vendor\\one.exe"'},
        {"name": "Two", "binary_path": '"c:\\vendor\\two.exe"'},
    ]

    results = service_permissions_inspector.inspect_service_permissions(services)

    assert calls == [["C:\\Vendor"]]
    assert len(results) == 2
    assert results[0]["status"] == results[1]["status"] == "success"


def test_skips_acl_collection_for_ambiguous_paths(monkeypatch):
    def unexpected_collection(paths):
        raise AssertionError("ACL batch should not be called.")

    monkeypatch.setattr(
        service_permissions_inspector,
        "get_paths_permissions",
        unexpected_collection,
    )
    results = service_permissions_inspector.inspect_service_permissions([
        {
            "name": "AmbiguousService",
            "binary_path": "C:\\Program Files\\Vendor\\service.exe",
        }
    ])

    assert results[0]["status"] == "inconclusive"
    assert results[0]["directory"] is None
    assert results[0]["analysis"] is None


def test_preserves_per_directory_access_denied_result(monkeypatch):
    def fake_get_paths_permissions(paths):
        return {
            paths[0]: {
                "path": paths[0],
                "status": "error",
                "error": "Access denied.",
            }
        }

    monkeypatch.setattr(
        service_permissions_inspector,
        "get_paths_permissions",
        fake_get_paths_permissions,
    )
    results = service_permissions_inspector.inspect_service_permissions([
        {
            "name": "RestrictedService",
            "binary_path": '"C:\\Restricted\\service.exe"',
        }
    ])

    assert results[0]["status"] == "inconclusive"
    assert results[0]["reason"] == "Access denied."
    assert results[0]["effective_access_confirmed"] is False


def test_one_failed_directory_does_not_discard_successful_results(monkeypatch):
    def fake_get_paths_permissions(paths):
        return {
            paths[0]: {
                "path": paths[0],
                "status": "error",
                "error": "Access denied.",
            },
            paths[1]: successful_acl(paths[1], owner="SYSTEM"),
        }

    monkeypatch.setattr(
        service_permissions_inspector,
        "get_paths_permissions",
        fake_get_paths_permissions,
    )
    results = service_permissions_inspector.inspect_service_permissions([
        {"name": "Restricted", "binary_path": '"C:\\Restricted\\svc.exe"'},
        {"name": "Healthy", "binary_path": '"C:\\Healthy\\svc.exe"'},
    ])

    assert results[0]["status"] == "inconclusive"
    assert results[0]["reason"] == "Access denied."
    assert results[1]["status"] == "success"
    assert results[1]["acl_owner"] == "SYSTEM"


def test_handles_invalid_acl_data_without_crashing(monkeypatch):
    monkeypatch.setattr(
        service_permissions_inspector,
        "get_paths_permissions",
        lambda paths: {paths[0]: None},
    )
    results = service_permissions_inspector.inspect_service_permissions([
        {"name": "Invalid", "binary_path": '"C:\\Example\\svc.exe"'}
    ])

    assert results[0]["status"] == "inconclusive"
    assert results[0]["acl_owner"] is None
    assert results[0]["reason"] == "Directory ACL data is invalid."


def test_handles_batch_failure_as_inconclusive(monkeypatch):
    def fail_batch(paths):
        raise RuntimeError("PowerShell batch unavailable.")

    monkeypatch.setattr(
        service_permissions_inspector,
        "get_paths_permissions",
        fail_batch,
    )
    results = service_permissions_inspector.inspect_service_permissions([
        {"name": "Broken", "binary_path": '"C:\\Example\\svc.exe"'}
    ])

    assert results[0]["status"] == "inconclusive"
    assert "PowerShell batch unavailable." in results[0]["reason"]


def test_preserves_service_and_directory_evidence(monkeypatch):
    monkeypatch.setattr(
        service_permissions_inspector,
        "get_paths_permissions",
        lambda paths: {paths[0]: successful_acl(paths[0])},
    )
    results = service_permissions_inspector.inspect_service_permissions([
        {
            "name": "ExampleService",
            "display_name": "Example Service",
            "binary_path": '"C:\\Example\\service.exe" --run',
        }
    ])

    result = results[0]
    assert result["service_name"] == "ExampleService"
    assert result["display_name"] == "Example Service"
    assert result["directory"] == "C:\\Example"
    assert result["acl_owner"] == "BUILTIN\\Administrators"
    assert result["effective_access_confirmed"] is False
