"""Command-line entry point for the ghidra-mcp server."""

from __future__ import annotations

import argparse
import logging
import sys

from ghidra_mcp.backend import (
    DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_GHIDRA_SERVER,
    DEFAULT_READ_TIMEOUT,
    GhidraBackend,
)
from ghidra_mcp.server import create_server

logger = logging.getLogger("ghidra_mcp")

TRANSPORTS = ["stdio", "streamable-http", "sse"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ghidra-mcp", description="MCP server for Ghidra")
    parser.add_argument(
        "--ghidra-server",
        default=DEFAULT_GHIDRA_SERVER,
        help=f"GhidraMCP backend URL in GUI mode (default: {DEFAULT_GHIDRA_SERVER})",
    )
    parser.add_argument(
        "--transport",
        default="stdio",
        choices=TRANSPORTS,
        help="MCP transport (default: stdio). 'sse' is deprecated; use 'streamable-http'.",
    )
    parser.add_argument(
        "--mcp-host",
        default="127.0.0.1",
        help="Bind host for HTTP transports (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--mcp-port", type=int, default=8081, help="Bind port for HTTP transports (default: 8081)"
    )
    parser.add_argument(
        "--connect-timeout",
        type=float,
        default=DEFAULT_CONNECT_TIMEOUT,
        help=f"Backend connect timeout in seconds (default: {DEFAULT_CONNECT_TIMEOUT})",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_READ_TIMEOUT,
        help=f"Backend read timeout in seconds (default: {DEFAULT_READ_TIMEOUT})",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)

    # stdout carries the MCP stdio stream, so logs must go to stderr.
    logging.basicConfig(
        level=logging.INFO, stream=sys.stderr, format="%(levelname)s:%(name)s:%(message)s"
    )
    if args.transport == "sse":
        logger.warning("The 'sse' transport is deprecated; use 'streamable-http'.")

    run_gui(args)


def run_gui(args: argparse.Namespace) -> None:
    backend = GhidraBackend(args.ghidra_server, args.connect_timeout, args.timeout)
    health = backend.health()
    if health is None:
        logger.warning(
            "GhidraMCP backend at %s is not reachable yet; tools will fail until Ghidra is "
            "running with the plugin enabled.",
            backend.base_url,
        )
        capabilities = None
    else:
        program = (health.get("program") or {}).get("name", "no program open")
        logger.info(
            "Connected to Ghidra %s (%s mode): %s",
            health.get("ghidra_version"),
            health.get("mode"),
            program,
        )
        capabilities = set(health.get("capabilities", []))
    mcp = create_server(backend, args.mcp_host, args.mcp_port, capabilities)
    serve(mcp, args)


def serve(mcp, args: argparse.Namespace) -> None:
    if args.transport != "stdio":
        path = "/mcp" if args.transport == "streamable-http" else "/sse"
        logger.info("Serving MCP on http://%s:%d%s", args.mcp_host, args.mcp_port, path)
    try:
        mcp.run(transport=args.transport)
    except KeyboardInterrupt:
        pass
