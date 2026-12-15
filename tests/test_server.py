import asyncio
import json

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from ghidra_mcp.backend import GhidraBackend
from ghidra_mcp.server import GUI_ONLY_TOOLS, create_server


def tool_names(mcp) -> set[str]:
    return {t.name for t in asyncio.run(mcp.list_tools())}


def call(mcp, tool, **args):
    result = asyncio.run(mcp.call_tool(tool, args))
    if isinstance(result, tuple):
        return result[1]
    return json.loads(result[0].text)


def test_expected_tool_count_with_gui_context():
    names = tool_names(create_server(GhidraBackend(), capabilities={"gui_context"}))
    assert len(names) == 101
    assert set(GUI_ONLY_TOOLS) <= names
    assert "delete_memory_block" in names


@pytest.mark.parametrize("capabilities", [None, {"gui_context"}])
def test_gui_tool_registered_when_available_or_unknown(capabilities):
    names = tool_names(create_server(GhidraBackend(), capabilities=capabilities))
    assert set(GUI_ONLY_TOOLS) <= names


def test_gui_tool_hidden_without_gui_context():
    names = tool_names(create_server(GhidraBackend(), capabilities=set()))
    assert not set(GUI_ONLY_TOOLS) & names
    assert {"get_metadata", "get_functions", "find_functions", "read_memory"} <= names
    assert len(names) == 100


def test_reference_tool_names_are_present():
    names = tool_names(create_server(GhidraBackend(), capabilities=set()))
    expected = {
        "get_metadata",
        "find_functions",
        "get_functions",
        "force_decompile",
        "rename_function",
        "set_function_prototype",
        "set_variable_type",
        "create_struct",
        "apply_data_type",
        "analyze_function_completeness",
        "detect_crypto_constants",
        "get_function_hash",
        "save_program",
    }
    assert expected <= names
    assert "list_functions" not in names
    assert "decompile_function" not in names


def test_delete_memory_block_forwards_name(fake_backend):
    payload = {"name": "blk", "deleted": True}
    fake_backend.ok("/delete_memory_block", payload)
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "delete_memory_block", name="blk") == payload
    method, path, params = fake_backend.requests[-1]
    assert (method, path) == ("POST", "/delete_memory_block")
    assert params["name"] == "blk"


def test_backend_error_becomes_tool_error(fake_backend):
    fake_backend.fail("/get_functions", 409, "AMBIGUOUS_NAME", "'f' matches 2 functions")
    mcp = create_server(GhidraBackend(fake_backend.url))
    with pytest.raises(ToolError, match="AMBIGUOUS_NAME"):
        asyncio.run(mcp.call_tool("get_functions", {"function": "f"}))


def test_structured_result_is_passed_through(fake_backend):
    page = {"items": [{"name": "main", "address": "00401000"}], "offset": 0, "limit": 100,
            "total": 1, "has_more": False}
    fake_backend.ok("/find_functions", page)
    mcp = create_server(GhidraBackend(fake_backend.url))
    assert call(mcp, "find_functions", name_pattern="ma") == page
    assert fake_backend.requests[-1][2]["name_pattern"] == "ma"


def test_complex_parameters_are_sent_as_json(fake_backend):
    fake_backend.ok("/create_struct", {"name": "S"})
    mcp = create_server(GhidraBackend(fake_backend.url))
    call(mcp, "create_struct", name="S", fields=[{"name": "f", "type": "int"}])
    method, path, params = fake_backend.requests[-1]
    assert (method, path) == ("POST", "/create_struct")
    assert params["name"] == "S"
    assert params["fields"] == [{"name": "f", "type": "int"}]


def test_rename_variables_requires_changes():
    mcp = create_server(GhidraBackend("http://127.0.0.1:1/"))
    with pytest.raises(ToolError, match="MISSING_PARAMETER"):
        asyncio.run(mcp.call_tool("rename_variables", {"function": "main"}))


def test_comment_requires_address_or_structure():
    mcp = create_server(GhidraBackend("http://127.0.0.1:1/"))
    with pytest.raises(ToolError, match="MISSING_PARAMETER"):
        asyncio.run(mcp.call_tool("set_comment", {"comment": "x"}))
