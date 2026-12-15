"""MCP tool definitions for the reference-compatible Ghidra tool surface."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

from ghidra_mcp.backend import BackendError, GhidraBackend

CAP_GUI_CONTEXT = "gui_context"
GUI_ONLY_TOOLS = ("get_ui_cursor",)

INSTRUCTIONS = """\
Tools for reverse engineering the program open in Ghidra. Start with get_metadata to confirm the
binary, find_functions to discover functions, and get_entry_points for analysis roots. Addresses
are hex strings such as "0x401000". List tools are paginated with offset/limit and report
has_more/total. Prefer address-based edits because names can be ambiguous.
Editing tools change the program in memory only; call save_program to persist the changes.
Tools that rewrite or discard existing work (disassemble_bytes, apply_data_type, delete_data_type,
create_memory_block, delete_memory_block, set_image_base, close_program) document their effect in
their descriptions. get_ui_cursor is GUI-only (gui_context capability).
"""

Result = dict[str, Any]


def create_server(
    backend: GhidraBackend,
    host: str = "127.0.0.1",
    port: int = 8081,
    capabilities: set[str] | None = None,
) -> FastMCP:
    mcp = FastMCP("ghidra-mcp", instructions=INSTRUCTIONS, host=host, port=port)
    gui_context = capabilities is None or CAP_GUI_CONTEXT in capabilities

    def call(method: str, endpoint: str, **params: Any) -> Any:
        try:
            return backend.request(method, endpoint, params)
        except BackendError as e:
            raise ToolError(str(e)) from e

    def get(endpoint: str, **params: Any) -> Any:
        return call("GET", endpoint, **params)

    def post(endpoint: str, **params: Any) -> Any:
        return call("POST", endpoint, **params)

    # ---- program & metadata ---------------------------------------------------------------

    @mcp.tool()
    def get_metadata() -> Result:
        """Program name, format, language, entry points, address range, size, and hashes."""
        return get("get_metadata")

    @mcp.tool()
    def get_address_spaces() -> Result:
        """List address spaces with type, range, and default flag."""
        return get("get_address_spaces")

    @mcp.tool()
    def get_language_metadata() -> Result:
        """Language/processor/compiler metadata, address spaces, and registers."""
        return get("get_language_metadata")

    @mcp.tool()
    def read_memory(address: str, length: int = 64) -> Result:
        """Read up to 4096 bytes as hex/ASCII; unmapped bytes appear as '??' and in gaps."""
        return get("read_memory", address=address, length=length)

    if gui_context:

        @mcp.tool()
        def get_ui_cursor() -> Result:
            """Current address, containing function, label, and data type from the Ghidra GUI.

            GUI-only: requires a CodeBrowser tool and the gui_context capability.
            """
            return get("get_ui_cursor")

    @mcp.tool()
    def convert_number(value: str, format: str | None = None) -> Result:
        """Convert a number between hex, decimal, binary, octal, and character forms."""
        return get("convert_number", value=value, format=format)

    # ---- listing & discovery --------------------------------------------------------------

    @mcp.tool()
    def find_functions(
        name_pattern: str | None = None,
        regex: bool = False,
        min_xrefs: int | None = None,
        max_xrefs: int | None = None,
        calling_convention: str | None = None,
        has_custom_name: bool | None = None,
        is_thunk: bool | None = None,
        is_external: bool | None = None,
        tag: str | None = None,
        sort_by: str = "address",
        offset: int = 0,
        limit: int = 100,
    ) -> Result:
        """Find functions by name, regex, xrefs, convention, tags, thunk/external state."""
        return get(
            "find_functions",
            name_pattern=name_pattern,
            regex=regex,
            min_xrefs=min_xrefs,
            max_xrefs=max_xrefs,
            calling_convention=calling_convention,
            has_custom_name=has_custom_name,
            is_thunk=is_thunk,
            is_external=is_external,
            tag=tag,
            sort_by=sort_by,
            offset=offset,
            limit=limit,
        )

    @mcp.tool()
    def get_function_count() -> Result:
        """Number of functions defined in program memory.

        External/import functions are reported separately as external_function_count; the
        response also includes total_function_count.
        """
        return get("get_function_count")

    @mcp.tool()
    def list_program_items(kind: str, offset: int = 0, limit: int = 100) -> Result:
        """List one inventory kind: classes, methods, namespaces, imports, exports, segments,
        data_items, or external_locations."""
        return get("list_program_items", kind=kind, offset=offset, limit=limit)

    @mcp.tool()
    def list_strings(filter: str | None = None, min_length: int = 1, offset: int = 0,
                     limit: int = 200) -> Result:
        """List defined strings, optionally filtered by substring and minimum length.

        Scans at most 100,000 defined data items. The response includes ``scanned`` and
        ``truncated`` so callers can detect an incomplete scan on very large programs.
        """
        return get("list_strings", filter=filter, min_length=min_length, offset=offset, limit=limit)

    @mcp.tool()
    def search_strings(pattern: str, regex: bool = False, offset: int = 0,
                       limit: int = 200) -> Result:
        """Search defined strings by substring or regular expression.

        Scans at most 100,000 defined data items. The response includes ``scanned`` and
        ``truncated`` so callers can detect an incomplete scan on very large programs.
        """
        return get("search_strings", pattern=pattern, regex=regex, offset=offset, limit=limit)

    @mcp.tool()
    def list_globals(filter: str | None = None, type_filter: str | None = None,
                     min_xrefs: int = 0, offset: int = 0, limit: int = 100) -> Result:
        """List global data symbols; type_filter may be all, defined, or undefined."""
        return get("list_globals", filter=filter, type_filter=type_filter,
                   min_xrefs=min_xrefs, offset=offset, limit=limit)

    @mcp.tool()
    def list_data_items_by_xrefs(min_xrefs: int = 0, offset: int = 0, limit: int = 100) -> Result:
        """List data items sorted by descending cross-reference count."""
        return get("list_data_items_by_xrefs", min_xrefs=min_xrefs, offset=offset, limit=limit)

    @mcp.tool()
    def get_entry_points() -> Result:
        """Program entry points with names and function references."""
        return get("get_entry_points")

    @mcp.tool()
    def list_calling_conventions() -> Result:
        """Available calling conventions and the default."""
        return get("list_calling_conventions")

    @mcp.tool()
    def get_external_location(address: str | None = None, name: str | None = None,
                              library: str | None = None) -> Result:
        """External location details by address, symbol name, or DLL/library name.

        Accepts resolved memory addresses and the EXTERNAL-space address of unresolved
        imports (for example ``EXTERNAL:00000001``, returned as ``external_space_address``).
        Names match the symbol name or the original imported name.
        """
        return get("get_external_location", address=address, name=name, library=library)

    # ---- functions ------------------------------------------------------------------------

    @mcp.tool()
    def get_functions(function: str | None = None, functions: str | None = None,
                      fields: str | None = None, include_call_context: bool = True) -> Result:
        """Everything about one function, or a bulk map keyed by reference. fields selects
        signature, classification, return_type, entry_point, body_start, body_end,
        decompiled_code, parameters, locals, plate_comment, comments, labels, tags, callers,
        callees, xrefs, disassembly."""
        return get("get_functions", function=function, functions=functions, fields=fields,
                   include_call_context=include_call_context)

    @mcp.tool()
    def disassemble_function(function: str | None = None, address: str | None = None,
                             offset: int = 0, limit: int = 500) -> Result:
        """Assembly listing for a function's body."""
        return get("disassemble_function", function=function, address=address,
                   offset=offset, limit=limit)

    @mcp.tool()
    def disassemble_bytes(address: str, bytes: str, count: int = 0,
                          patch: bool = False) -> Result:
        """Disassemble supplied bytes at an address without modifying the program.

        The default is a read-only decode: no memory, code units, or blocks are written. Set
        patch=true to write the bytes, clear existing instructions in the range, and disassemble
        them in place; unmapped addresses get an overlay memory block whose qualified address is
        returned. Patched memory is unsaved until save_program.
        """
        return post("disassemble_bytes", address=address, bytes=bytes, count=count,
                    patch=patch)

    @mcp.tool()
    def force_decompile(function: str | None = None, address: str | None = None) -> Result:
        """Force a fresh decompilation and return the C pseudocode."""
        return get("force_decompile", function=function, address=address)

    @mcp.tool()
    def rename_function(new_name: str, function: str | None = None, address: str | None = None,
                        name: str | None = None) -> Result:
        """Rename a function identified by name or address."""
        return post("rename_function", new_name=new_name, function=function,
                    address=address, name=name)

    @mcp.tool()
    def rename_variables(function: str | None = None, function_address: str | None = None,
                         address: str | None = None, name: str | None = None,
                         variables: Any = None, old_name: str | None = None,
                         new_name: str | None = None) -> Result:
        """Rename one variable, or a JSON array of {old_name,new_name} entries atomically."""
        if not variables and not (old_name and new_name):
            raise ToolError("[MISSING_PARAMETER] variables or old_name/new_name is required")
        return post("rename_variables", function=function, function_address=function_address,
                    address=address, name=name, variables=variables, old_name=old_name,
                    new_name=new_name)

    @mcp.tool()
    def set_function_prototype(prototype: str, function: str | None = None,
                               function_address: str | None = None, address: str | None = None,
                               name: str | None = None) -> Result:
        """Apply a C prototype such as 'int foo(char *buf, int len)'."""
        return post("set_function_prototype", prototype=prototype, function=function,
                    function_address=function_address, address=address, name=name)

    @mcp.tool()
    def set_variable_type(new_type: str, variable_name: str | None = None,
                          function: str | None = None, function_address: str | None = None,
                          address: str | None = None, name: str | None = None) -> Result:
        """Set a local or parameter's data type. Use variable_name='this' for C++ this."""
        return post("set_variable_type", new_type=new_type, variable_name=variable_name,
                    function=function, function_address=function_address, address=address,
                    name=name)

    @mcp.tool()
    def set_variables(variables: Any, function: str | None = None,
                      function_address: str | None = None, address: str | None = None,
                      name: str | None = None) -> Result:
        """Batch create/retype/rename variables from [{name, type, new_name}] entries."""
        return post("set_variables", variables=variables, function=function,
                    function_address=function_address, address=address, name=name)

    @mcp.tool()
    def set_variable_storage(storage: str, variable_name: str, function: str | None = None,
                             function_address: str | None = None, address: str | None = None,
                             name: str | None = None) -> Result:
        """Set variable storage, e.g. EAX:4, R0:4,R2:4, or Stack[-0x10]:4."""
        return post("set_variable_storage", storage=storage, variable_name=variable_name,
                    function=function, function_address=function_address, address=address, name=name)

    @mcp.tool()
    def create_function(address: str, name: str | None = None,
                        body_end: str | None = None) -> Result:
        """Create a function at an address, optionally with an explicit body end."""
        return post("create_function", address=address, name=name, body_end=body_end)

    @mcp.tool()
    def delete_function(function: str | None = None, function_address: str | None = None,
                        address: str | None = None, name: str | None = None) -> Result:
        """Delete the function at or containing an address."""
        return post("delete_function", function=function, function_address=function_address,
                    address=address, name=name)

    @mcp.tool()
    def set_function_no_return(function: str | None = None,
                               function_address: str | None = None,
                               address: str | None = None, name: str | None = None,
                               no_return: bool = True) -> Result:
        """Mark a function as no-return, or clear that mark."""
        return post("set_function_no_return", function=function,
                    function_address=function_address, address=address, name=name,
                    no_return=no_return)

    @mcp.tool()
    def set_function_calling_convention(calling_convention: str,
                                        function: str | None = None,
                                        function_address: str | None = None,
                                        address: str | None = None,
                                        name: str | None = None) -> Result:
        """Set a function's calling convention."""
        return post("set_function_calling_convention",
                    calling_convention=calling_convention, function=function,
                    function_address=function_address, address=address, name=name)

    @mcp.tool()
    def set_function_this_type(this_type: str, function: str | None = None,
                               function_address: str | None = None, address: str | None = None,
                               name: str | None = None) -> Result:
        """Associate a member function with its class so the implicit this is typed."""
        return post("set_function_this_type", this_type=this_type, function=function,
                    function_address=function_address, address=address, name=name)

    @mcp.tool()
    def batch_rename_function_components(function: str | None = None,
                                         function_address: str | None = None,
                                         address: str | None = None, name: str | None = None,
                                         new_name: str | None = None,
                                         prototype: str | None = None,
                                         variables: Any = None) -> Result:
        """Rename a function and its variables/prototype in one operation."""
        return post("batch_rename_function_components", function=function,
                    function_address=function_address, address=address, name=name,
                    new_name=new_name, prototype=prototype, variables=variables)

    @mcp.tool()
    def list_class_members(class_name: str | None = None, name: str | None = None) -> Result:
        """List member functions of a C++ class namespace."""
        return get("list_class_members", class_name=class_name, name=name)

    @mcp.tool()
    def add_function_tag(tags: str, function: str | None = None,
                         function_address: str | None = None, address: str | None = None,
                         name: str | None = None) -> Result:
        """Attach one or more comma-separated tags to a function."""
        return post("add_function_tag", tags=tags, function=function,
                    function_address=function_address, address=address, name=name)

    @mcp.tool()
    def remove_function_tag(tags: str, function: str | None = None,
                            function_address: str | None = None, address: str | None = None,
                            name: str | None = None) -> Result:
        """Detach one or more comma-separated tags from a function."""
        return post("remove_function_tag", tags=tags, function=function,
                    function_address=function_address, address=address, name=name)

    @mcp.tool()
    def list_function_tags() -> Result:
        """List program-wide function tags with comments and use counts."""
        return get("list_function_tags")

    # ---- xrefs & call graphs ---------------------------------------------------------------

    @mcp.tool()
    def get_xrefs_to(address: str | None = None, addresses: str | None = None,
                     offset: int = 0, limit: int = 100) -> Result:
        """References to one address, or a map keyed by a comma-separated address list."""
        if not address and not addresses:
            raise ToolError("[MISSING_PARAMETER] address or addresses is required")
        return get("get_xrefs_to", address=address, addresses=addresses,
                   offset=offset, limit=limit)

    @mcp.tool()
    def get_xrefs_from(address: str, offset: int = 0, limit: int = 100) -> Result:
        """References from a single instruction or data address."""
        return get("get_xrefs_from", address=address, offset=offset, limit=limit)

    @mcp.tool()
    def add_memory_reference(from_address: str, to_address: str, ref_type: str = "DATA",
                             source_type: str = "USER_DEFINED",
                             operand_index: int = -1) -> Result:
        """Add a user-defined cross-reference between two addresses."""
        return post("add_memory_reference", from_address=from_address, to_address=to_address,
                    ref_type=ref_type, source_type=source_type, operand_index=operand_index)

    @mcp.tool()
    def remove_reference(from_address: str, to_address: str | None = None,
                         ref_type: str | None = None) -> Result:
        """Remove matching references from an address."""
        return post("remove_reference", from_address=from_address, to_address=to_address,
                    ref_type=ref_type)

    @mcp.tool()
    def get_function_call_graph(function: str | None = None, address: str | None = None,
                                name: str | None = None, direction: str = "both",
                                depth: int = 2, limit: int = 200) -> Result:
        """Traverse the call graph from a function with a depth and result limit."""
        return get("get_function_call_graph", function=function, address=address, name=name,
                   direction=direction, depth=depth, limit=limit)

    @mcp.tool()
    def get_full_call_graph(offset: int = 0, limit: int = 500) -> Result:
        """Whole-program call graph, with paginated nodes and all edges."""
        return get("get_full_call_graph", offset=offset, limit=limit)

    @mcp.tool()
    def analyze_call_graph(from_function: str, to_function: str, max_depth: int = 8) -> Result:
        """Find call-path chains between two functions."""
        return get("analyze_call_graph", from_function=from_function, to_function=to_function,
                   max_depth=max_depth)

    # ---- comments -------------------------------------------------------------------------

    @mcp.tool()
    def get_comment(address: str | None = None, addresses: str | None = None) -> Result:
        """All comment kinds at one address, or a bulk list for comma-separated addresses."""
        if not address and not addresses:
            raise ToolError("[MISSING_PARAMETER] address or addresses is required")
        return get("get_comment", address=address, addresses=addresses)

    @mcp.tool()
    def set_comment(comment: str | None = None, address: str | None = None,
                    type: str | None = None, struct_name: str | None = None) -> Result:
        """Set a plate/pre/eol/post/repeatable comment, or a structure description."""
        if not address and not struct_name:
            raise ToolError("[MISSING_PARAMETER] address or struct_name is required")
        return post("set_comment", comment=comment, address=address, type=type,
                    struct_name=struct_name)

    @mcp.tool()
    def batch_set_comments(comments: Any) -> Result:
        """Set multiple comments from [{address, comment, type}] entries."""
        return post("batch_set_comments", comments=comments)

    @mcp.tool()
    def clear_function_comments(function: str | None = None,
                                function_address: str | None = None,
                                address: str | None = None, name: str | None = None) -> Result:
        """Clear every comment inside a function's body."""
        return post("clear_function_comments", function=function,
                    function_address=function_address, address=address, name=name)

    # ---- symbols & labels -----------------------------------------------------------------

    @mcp.tool()
    def rename_symbol(new_name: str, address: str | None = None, name: str | None = None,
                      old_name: str | None = None) -> Result:
        """Rename a function/data symbol by address or existing name."""
        return post("rename_symbol", new_name=new_name, address=address, name=name,
                    old_name=old_name)

    @mcp.tool()
    def create_label(address: str | None = None, name: str | None = None,
                     labels: Any = None, primary: bool = False) -> Result:
        """Create one label, or a batch from [{address,name}] entries."""
        return post("create_label", address=address, name=name, labels=labels, primary=primary)

    @mcp.tool()
    def delete_label(address: str | None = None, name: str | None = None,
                     labels: Any = None) -> Result:
        """Delete one label, or a batch from [{address,name}] entries."""
        return post("delete_label", address=address, name=name, labels=labels)

    @mcp.tool()
    def can_rename_at_address(address: str) -> Result:
        """Check whether an address is in memory or has a code unit suitable for renaming."""
        return get("can_rename_at_address", address=address)

    # ---- data types -----------------------------------------------------------------------

    @mcp.tool()
    def find_data_types(pattern: str | None = None, name: str | None = None,
                        category: str | None = None, offset: int = 0,
                        limit: int = 100) -> Result:
        """Find data types by name/path pattern and category."""
        return get("find_data_types", pattern=pattern, name=name, category=category,
                   offset=offset, limit=limit)

    @mcp.tool()
    def get_type_size(type_name: str | None = None, name: str | None = None,
                      struct_name: str | None = None) -> Result:
        """Get a data type's size, path, kind, and description."""
        return get("get_type_size", type_name=type_name, name=name, struct_name=struct_name)

    @mcp.tool()
    def get_struct_layout(struct_name: str | None = None, type_name: str | None = None,
                          name: str | None = None) -> Result:
        """Get a structure's fields, offsets, sizes, and comments."""
        return get("get_struct_layout", struct_name=struct_name, type_name=type_name, name=name)

    @mcp.tool()
    def get_enum_values(enum_name: str | None = None, type_name: str | None = None,
                        name: str | None = None) -> Result:
        """Get enum member names, values, and comments."""
        return get("get_enum_values", enum_name=enum_name, type_name=type_name, name=name)

    @mcp.tool()
    def get_valid_data_types() -> Result:
        """List valid built-in type names plus the program's existing types."""
        return get("get_valid_data_types")

    @mcp.tool()
    def create_struct(name: str, fields: Any, replace_placeholder: bool = False,
                      category_path: str | None = None) -> Result:
        """Create a structure from [{name,type,offset?,size?,comment?}] fields."""
        return post("create_struct", name=name, fields=fields,
                    replace_placeholder=replace_placeholder, category_path=category_path)

    @mcp.tool()
    def create_enum(name: str, values: Any, size: int = 4,
                    category_path: str | None = None) -> Result:
        """Create an enum from {NAME: value} or [{name,value}] entries."""
        return post("create_enum", name=name, values=values, size=size,
                    category_path=category_path)

    @mcp.tool()
    def add_struct_field(field_name: str, field_type: str,
                         struct_name: str | None = None, name: str | None = None,
                         offset: int = -1, comment: str | None = None) -> Result:
        """Add a field to a structure, optionally at an explicit offset."""
        return post("add_struct_field", field_name=field_name, field_type=field_type,
                    struct_name=struct_name, name=name, offset=offset, comment=comment)

    @mcp.tool()
    def remove_struct_field(struct_name: str | None = None, name: str | None = None,
                            field_name: str | None = None, offset: int = -1) -> Result:
        """Remove a structure field by name or offset."""
        return post("remove_struct_field", struct_name=struct_name, name=name,
                    field_name=field_name, offset=offset)

    @mcp.tool()
    def modify_struct_field(field_name: str, struct_name: str | None = None,
                            name: str | None = None, new_name: str | None = None,
                            new_type: str | None = None, new_offset: int = -1,
                            comment: str | None = None) -> Result:
        """Rename, retype, or move a structure field."""
        return post("modify_struct_field", field_name=field_name, struct_name=struct_name,
                    name=name, new_name=new_name, new_type=new_type, new_offset=new_offset,
                    comment=comment)

    @mcp.tool()
    def resize_struct(new_size: int, struct_name: str | None = None,
                      name: str | None = None) -> Result:
        """Set a structure's total size."""
        return post("resize_struct", new_size=new_size, struct_name=struct_name, name=name)

    @mcp.tool()
    def recreate_struct(name: str, fields: Any, category_path: str | None = None) -> Result:
        """Delete and recreate a structure in one atomic operation."""
        return post("recreate_struct", name=name, fields=fields, category_path=category_path)

    @mcp.tool()
    def apply_data_type(address: str, type_name: str | None = None,
                        data_type: str | None = None, type: str | None = None,
                        clear_existing: bool = True) -> Result:
        """Apply a data type at an address, optionally clearing the full existing item first.

        This replaces whatever is at the address. clear_existing (default true) clears the entire
        containing code unit or data item before creating the new type, not just the new type's
        length; pass false to keep the surrounding item. The response reports previous_type and
        previous_size when an item was replaced. Changes are in memory until save_program.
        """
        return post("apply_data_type", address=address, type_name=type_name,
                    data_type=data_type, type=type, clear_existing=clear_existing)

    @mcp.tool()
    def delete_data_type(type_name: str | None = None, name: str | None = None,
                         force: bool = False) -> Result:
        """Delete a data type, reporting references unless force is true.

        Destructive: force=true also clears data items that reference the type before removing it
        and returns their addresses in ``cleared_data``. Without force, a referenced type is not
        deleted and the call fails with error code ``TYPE_IN_USE``. Changes are in memory until
        save_program.
        """
        return post("delete_data_type", type_name=type_name, name=name, force=force)

    @mcp.tool()
    def rename_data_type(new_name: str, type_name: str | None = None,
                         old_name: str | None = None, name: str | None = None) -> Result:
        """Rename a data type in place."""
        return post("rename_data_type", new_name=new_name, type_name=type_name,
                    old_name=old_name, name=name)

    @mcp.tool()
    def clone_data_type(new_name: str, type_name: str | None = None, name: str | None = None,
                        category_path: str | None = None) -> Result:
        """Clone a data type under a new name."""
        return post("clone_data_type", new_name=new_name, type_name=type_name, name=name,
                    category_path=category_path)

    # ---- analysis -------------------------------------------------------------------------

    @mcp.tool()
    def analyze_function_completeness(function: str | None = None,
                                      address: str | None = None, name: str | None = None,
                                      addresses: str | None = None) -> Result:
        """Score documentation completeness for one function or many addresses."""
        return get("analyze_function_completeness", function=function, address=address,
                   name=name, addresses=addresses)

    @mcp.tool()
    def analyze_function_complete(function: str | None = None, address: str | None = None,
                                  name: str | None = None) -> Result:
        """Comprehensive single-call function analysis."""
        return get("analyze_function_complete", function=function, address=address, name=name)

    @mcp.tool()
    def analyze_for_documentation(function: str | None = None, address: str | None = None,
                                  name: str | None = None) -> Result:
        """Composite analysis for the documentation workflow."""
        return get("analyze_for_documentation", function=function, address=address, name=name)

    @mcp.tool()
    def find_next_undefined_function(after: str | None = None) -> Result:
        """Find the next auto-named function without a plate comment."""
        return get("find_next_undefined_function", after=after)

    @mcp.tool()
    def analyze_control_flow(function: str | None = None, address: str | None = None,
                             name: str | None = None) -> Result:
        """Control-flow graph node/edge counts and cyclomatic complexity."""
        return get("analyze_control_flow", function=function, address=address, name=name)

    @mcp.tool()
    def find_dead_code(function: str | None = None, offset: int = 0,
                       limit: int = 200) -> Result:
        """Find unreachable basic blocks, for one function or the whole program."""
        return get("find_dead_code", function=function, offset=offset, limit=limit)

    @mcp.tool()
    def find_similar_functions(function: str | None = None, address: str | None = None,
                               functions: str | None = None, offset: int = 0,
                               limit: int = 100) -> Result:
        """Find structurally similar functions by opcode-sequence distance."""
        return get("find_similar_functions", function=function, address=address,
                   functions=functions, offset=offset, limit=limit)

    @mcp.tool()
    def detect_array_bounds(address: str, max_count: int = 1024) -> Result:
        """Infer an array's element type and count at an address."""
        return get("detect_array_bounds", address=address, max_count=max_count)

    @mcp.tool()
    def find_code_gaps(offset: int = 0, limit: int = 200) -> Result:
        """Find undefined byte ranges in executable memory."""
        return get("find_code_gaps", offset=offset, limit=limit)

    @mcp.tool()
    def analyze_data_region(address: str, length: int = 256) -> Result:
        """Inspect defined data items in an address range."""
        return get("analyze_data_region", address=address, length=length)

    @mcp.tool()
    def inspect_memory_content(address: str, length: int = 256) -> Result:
        """Memory hex/ASCII inspection plus extracted printable strings."""
        return get("inspect_memory_content", address=address, length=length)

    @mcp.tool()
    def search_byte_patterns(pattern: str | None = None, bytes: str | None = None,
                             address: str | None = None, max_results: int = 100) -> Result:
        """Search for a hex byte pattern with ?? wildcards."""
        if not pattern and not bytes:
            raise ToolError("[MISSING_PARAMETER] pattern is required")
        return get("search_byte_patterns", pattern=pattern, bytes=bytes, address=address,
                   max_results=max_results)

    @mcp.tool()
    def search_instructions(pattern: str, regex: bool = False, offset: int = 0,
                            limit: int = 200) -> Result:
        """Search instructions by mnemonic/operand text or regex."""
        return get("search_instructions", pattern=pattern, regex=regex, offset=offset, limit=limit)

    @mcp.tool()
    def detect_crypto_constants(offset: int = 0, limit: int = 100) -> Result:
        """Detect common crypto constants in program bytes."""
        return get("detect_crypto_constants", offset=offset, limit=limit)

    @mcp.tool()
    def find_anti_analysis_techniques(offset: int = 0, limit: int = 100) -> Result:
        """Detect anti-debug, anti-VM, and timing techniques in imports/strings."""
        return get("find_anti_analysis_techniques", offset=offset, limit=limit)

    @mcp.tool()
    def analyze_api_call_chains(offset: int = 0, limit: int = 100) -> Result:
        """Find functions calling multiple suspicious APIs."""
        return get("analyze_api_call_chains", offset=offset, limit=limit)

    @mcp.tool()
    def extract_iocs_with_context(offset: int = 0, limit: int = 100) -> Result:
        """Extract URLs, IPs, domains, and paths with containing-function context."""
        return get("extract_iocs_with_context", offset=offset, limit=limit)

    # ---- documentation --------------------------------------------------------------------

    @mcp.tool()
    def get_function_documentation(function: str | None = None, address: str | None = None,
                                   name: str | None = None) -> Result:
        """Export a function's signature, comments, parameters, and locals."""
        return get("get_function_documentation", function=function, address=address, name=name)

    @mcp.tool()
    def get_function_hash(function: str | None = None, address: str | None = None,
                          name: str | None = None, functions: str | None = None) -> Result:
        """Normalized opcode SHA-256 hash for one function or a comma-separated list."""
        return get("get_function_hash", function=function, address=address, name=name,
                   functions=functions)

    @mcp.tool()
    def diff_functions(function_a: str, function_b: str, include_code: bool = False) -> Result:
        """Structured opcode-sequence diff between two functions."""
        return get("diff_functions", function_a=function_a, function_b=function_b,
                   include_code=include_code)

    # ---- program management ---------------------------------------------------------------

    @mcp.tool()
    def save_program(comment: str | None = None) -> Result:
        """Save the current program, persisting in-memory edits to the project.

        Nothing is written until this (or save_all_programs) is called. comment becomes the
        version comment, defaulting to "Saved by ghidra-mcp".
        """
        return post("save_program", comment=comment)

    @mcp.tool()
    def save_all_programs(comment: str | None = None) -> Result:
        """Save every open program, persisting their in-memory edits.

        Per-program failures are reported in the response rather than aborting the others.
        """
        return post("save_all_programs", comment=comment)

    @mcp.tool()
    def list_open_programs() -> Result:
        """List every open program with path, language, and current flag."""
        return get("list_open_programs")

    @mcp.tool()
    def switch_program(name: str | None = None, path: str | None = None) -> Result:
        """Switch the current program by name or project path."""
        return post("switch_program", name=name, path=path)

    @mcp.tool()
    def close_program(name: str | None = None, path: str | None = None) -> Result:
        """Close a program by name or project path.

        The tool does not save: call save_program first if you want to keep edits. Ghidra may
        prompt to save when running in the GUI.
        """
        return post("close_program", name=name, path=path)

    @mcp.tool()
    def reanalyze() -> Result:
        """Start auto-analysis on the current program."""
        return post("reanalyze")

    @mcp.tool()
    def analysis_status() -> Result:
        """Report whether auto-analysis is running."""
        return get("analysis_status")

    @mcp.tool()
    def list_bookmarks(type: str | None = None, category: str | None = None,
                       offset: int = 0, limit: int = 100) -> Result:
        """List bookmarks with optional type/category filters."""
        return get("list_bookmarks", type=type, category=category, offset=offset, limit=limit)

    @mcp.tool()
    def set_bookmark(address: str, type: str = "Note", category: str | None = None,
                     comment: str | None = None) -> Result:
        """Create or update a bookmark."""
        return post("set_bookmark", address=address, type=type, category=category,
                    comment=comment)

    @mcp.tool()
    def delete_bookmark(address: str, type: str | None = None,
                        category: str | None = None) -> Result:
        """Delete matching bookmarks at an address."""
        return post("delete_bookmark", address=address, type=type, category=category)

    @mcp.tool()
    def create_memory_block(name: str, address: str, size: int, read: bool = True,
                            write: bool = True, execute: bool = False,
                            bytes: str | None = None, overlay: bool = False) -> Result:
        """Create a memory block, optionally initialized with hex bytes.

        This adds and initializes program memory and is unsaved until save_program. It fails if
        the range overlaps an existing block. ``overlay=True`` creates a new overlay address
        space rather than modifying the loaded image. Read it with a qualified address,
        ``<address_space>::<address>``; the response's ``address_space`` and ``qualified_start``
        give the exact prefix (usually the block name).
        """
        return post("create_memory_block", name=name, address=address, size=size, read=read,
                    write=write, execute=execute, bytes=bytes, overlay=overlay)

    @mcp.tool()
    def set_memory_block(name: str, new_name: str | None = None, read: bool = True,
                         write: bool = True, execute: bool = False,
                         comment: str | None = None) -> Result:
        """Rename a memory block and update its permissions/comment."""
        return post("set_memory_block", name=name, new_name=new_name, read=read, write=write,
                    execute=execute, comment=comment)

    @mcp.tool()
    def delete_memory_block(name: str) -> Result:
        """Delete a memory block, including overlay blocks, and return its metadata.

        Destructive: the block's bytes and the code/data defined in it are removed. Changes are
        unsaved until save_program.
        """
        return post("delete_memory_block", name=name)

    @mcp.tool()
    def set_image_base(address: str) -> Result:
        """Rebase the program image to a new base address.

        This shifts every address in the program; addresses from earlier responses no longer
        resolve afterward. Re-read get_metadata after rebasing. The change is in memory until
        save_program.
        """
        return post("set_image_base", address=address)

    return mcp
