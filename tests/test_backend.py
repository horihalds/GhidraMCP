import pytest

from ghidra_mcp.backend import BackendError, GhidraBackend


def test_success_returns_data(fake_backend):
    fake_backend.ok("/get_metadata", {"name": "a.out"})
    assert GhidraBackend(fake_backend.url).get("get_metadata") == {"name": "a.out"}


def test_error_envelope_raises_with_code(fake_backend):
    fake_backend.fail("/get_functions", 404, "FUNCTION_NOT_FOUND", "No function at 0x10")
    with pytest.raises(BackendError) as info:
        GhidraBackend(fake_backend.url).get("get_functions", function="0x10")
    assert info.value.code == "FUNCTION_NOT_FOUND"
    assert info.value.status == 404
    assert "0x10" in str(info.value)


def test_plain_text_response_is_reported_as_old_plugin(fake_backend):
    fake_backend.routes["/find_functions"] = (200, "main at 00401000")
    with pytest.raises(BackendError) as info:
        GhidraBackend(fake_backend.url).get("find_functions")
    assert info.value.code == "BAD_RESPONSE"


def test_unreachable_backend():
    with pytest.raises(BackendError) as info:
        GhidraBackend("http://127.0.0.1:1/", connect_timeout=0.5).get("health")
    assert info.value.code == "BACKEND_UNAVAILABLE"


def test_none_params_are_dropped_and_post_is_form_encoded(fake_backend):
    fake_backend.ok("/rename_variables", {})
    GhidraBackend(fake_backend.url).post(
        "rename_variables", function_address="0x1", function=None, old_name="a", new_name="b"
    )
    method, path, params = fake_backend.requests[-1]
    assert (method, path) == ("POST", "/rename_variables")
    assert params == {"function_address": "0x1", "old_name": "a", "new_name": "b"}


def test_health_returns_none_when_unreachable():
    assert GhidraBackend("http://127.0.0.1:1/").health(timeout=0.5) is None
