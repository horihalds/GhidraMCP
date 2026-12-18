# ghidraMCP

ghidraMCP is a Model Context Protocol server that lets LLMs autonomously reverse engineer applications. It exposes numerous tools from core Ghidra functionality to MCP clients.

# Features

MCP Server + Ghidra Plugin

- **101 MCP tools** covering program metadata, listings, decompilation, call graphs,
  function/variable editing, comments, symbols, data types, analysis, malware triage,
  documentation, bookmarks, memory blocks, and program management
- Decompile functions and bulk-analyze callers/callees/xrefs with `get_functions`
- Automatically rename functions, variables, data, and labels
- Create and edit structs, enums, unions, and applied data types
- Find code gaps, dead code, similar functions, crypto constants, anti-analysis
  techniques, and IOCs
- List methods, imports, exports, segments, globals, strings, and other program inventory

# Installation

## Prerequisites

- Install [Ghidra](https://ghidra-sre.org) 12.2
- Install [uv](https://docs.astral.sh/uv/) (or Python 3.10+ with `pip install git+https://github.com/horihalds/GhidraMCP`, then use `ghidra-mcp` as the command below)

## Ghidra Plugin

First, download the latest [release](https://github.com/horihalds/GhidraMCP/releases) from this repository. This contains the Ghidra plugin. Then, import the plugin into Ghidra:

1. Run Ghidra
2. Select `File` -> `Install Extensions`
3. Click the `+` button
4. Select the `ghidra_12.2_PUBLIC_<date>_GhidraMCP.zip` from the downloaded release
5. Restart Ghidra
6. Make sure the GhidraMCPPlugin is enabled in `File` -> `Configure` -> `Developer`
7. *Optional*: Configure the port with `Edit` -> `Tool Options` -> `GhidraMCP HTTP Server` -> `Server Port` (default: `8080`)

Open a program in the CodeBrowser after installing the extension. The plugin listens on `0.0.0.0` (all interfaces) on port `8080` by default. The backend has no authentication, so any host that can reach the port can read and modify the open program.

## OpenCode

Add the server to your `opencode.jsonc` (project or global config):

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "ghidra": {
        "type": "local",
        "command": [
          "uvx",
          "--from",
          "git+https://github.com/horihalds/GhidraMCP",
          "ghidra-mcp",
          "--ghidra-server",
          "http://127.0.0.1:8080/"
        ]
      }
    }
  }
}
```

Alternatively, add it with the CLI:

```sh
opencode mcp add ghidra --global -- uvx --from git+https://github.com/horihalds/GhidraMCP ghidra-mcp --ghidra-server http://127.0.0.1:8080/
```

The `--ghidra-server` URL should point to the target Ghidra instance. If not set, it defaults to `http://127.0.0.1:8080/`.

# Tool Safety

Every editing tool changes the program in memory. Nothing is written to the Ghidra project until
you call `save_program` (current program) or `save_all_programs`. `close_program` does not save on
its own, so persist edits first.

These tools rewrite or discard existing work. They are safe when used deliberately, but check the
target address or name and save afterwards.

| Tool | Effect | Guard / recovery |
| --- | --- | --- |
| `disassemble_bytes` | Read-only decode by default. `patch=true` writes the bytes, clears any existing instructions in the range, and creates an overlay block for unmapped addresses. | Omit `patch` for analysis only; the response reports `patched` and any `overlay_block`. |
| `apply_data_type` | Replaces what is at the address. `clear_existing=true` (default) clears the entire containing code unit or data item, not just the new type's length. | Pass `clear_existing=false` to keep the surrounding item; the response reports `previous_type` / `previous_size`. |
| `delete_data_type` | Removes a type. `force=true` clears data items that reference the type before deleting it, even when references exist. | Default mode reports references and refuses; review them before using `force=true`. |
| `create_memory_block` | Adds and initializes memory; fails if the range overlaps an existing block. `overlay=true` creates a new address space instead of changing the loaded image. | Read overlay data via `<address_space>::<address>` using the response's `address_space` / `qualified_start`. |
| `delete_memory_block` | Removes a memory block and its contents, including overlay blocks. | Name must match exactly; the response returns the removed block's metadata. |
| `set_image_base` | Rebases the whole program image; addresses from earlier responses no longer resolve. | Re-read `get_metadata` after rebasing and prefer address-based lookups. |
| `close_program` | Closes an open program. The tool itself does not save, and unsaved edits are discarded without a GUI prompt. | Call `save_program` (or `save_all_programs`) first. |

`get_ui_cursor` is GUI-only: it reads the CodeBrowser cursor and is registered only when the
plugin reports the `gui_context` capability. Clients connected to a plugin without a GUI tool do
not see the tool.

## Quiet MCP edits

MCP writes trigger Ghidra auto-analysis. If an analyzer logs a warning or error, Ghidra normally
opens a modal **Auto Analysis Summary** dialog, which can bring the CodeBrowser to the front. The
`Quiet MCP edits` tool option (under `GhidraMCP HTTP Server`, default on) suppresses that dialog for
analysis that ends within two minutes of an MCP write. The messages are still written to the Ghidra
log. Disable the option if you want Ghidra's stock summary dialog for every analysis.

# Building from Source

1. Set `GHIDRA_INSTALL_DIR` to your Ghidra 12.2 directory
2. Build the extension with Gradle (Java 25) by running:

`cd extension && $GHIDRA_INSTALL_DIR/support/gradle/gradlew buildExtension`

The generated zip file in `extension/dist/` includes the built Ghidra plugin and its resources. These files are required for Ghidra to recognize the new extension:

- lib/GhidraMCP.jar
- extension.properties
- Module.manifest

The Python MCP server can be run from a checkout with `uv run ghidra-mcp`, and tested with `uv run pytest`.

Java service regressions run headlessly against Ghidra:

```sh
GHIDRA_INSTALL_DIR=/path/to/ghidra_12.2_PUBLIC tests/run_headless_regressions.sh
```

Set `REGRESSION_BINARY=/path/to/elf64-binary` to also exercise the installed sample program
(including `Elf64_Ehdr` replacement) instead of the generated raw binary.
