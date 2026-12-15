# ghidraMCP

ghidraMCP is a Model Context Protocol server that lets LLMs autonomously reverse engineer applications. It exposes numerous tools from core Ghidra functionality to MCP clients.

# Features

MCP Server + Ghidra Plugin

- **100 MCP tools** covering program metadata, listings, decompilation, call graphs,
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
- Install [uv](https://docs.astral.sh/uv/) (or Python 3.10+ with `pip install git+https://github.com/LaurieWired/GhidraMCP`, then use `ghidra-mcp` as the command below)

## Ghidra Plugin

First, download the latest [release](https://github.com/LaurieWired/GhidraMCP/releases) from this repository. This contains the Ghidra plugin. Then, import the plugin into Ghidra:

1. Run Ghidra
2. Select `File` -> `Install Extensions`
3. Click the `+` button
4. Select the `ghidra_12.2_PUBLIC_<date>_GhidraMCP.zip` from the downloaded release
5. Restart Ghidra
6. Make sure the GhidraMCPPlugin is enabled in `File` -> `Configure` -> `Developer`
7. *Optional*: Configure the port with `Edit` -> `Tool Options` -> `GhidraMCP HTTP Server` -> `Server Port` (default: `8080`)

Open a program in the CodeBrowser after installing the extension. The plugin serves the current program on `127.0.0.1` only.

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
          "git+https://github.com/LaurieWired/GhidraMCP",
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
opencode mcp add ghidra --global -- uvx --from git+https://github.com/LaurieWired/GhidraMCP ghidra-mcp --ghidra-server http://127.0.0.1:8080/
```

The `--ghidra-server` URL should point to the target Ghidra instance. If not set, it defaults to `http://127.0.0.1:8080/`.

# Building from Source

1. Set `GHIDRA_INSTALL_DIR` to your Ghidra 12.2 directory
2. Build the extension with Gradle (Java 25) by running:

`cd extension && $GHIDRA_INSTALL_DIR/support/gradle/gradlew buildExtension`

The generated zip file in `extension/dist/` includes the built Ghidra plugin and its resources. These files are required for Ghidra to recognize the new extension:

- lib/GhidraMCP.jar
- extension.properties
- Module.manifest

The Python MCP server can be run from a checkout with `uv run ghidra-mcp`, and tested with `uv run pytest`.
