"""What an MCP client receives from the Auditex server: one request through the SDK's own client and server.

The server is built as ``auditex-mcp`` builds it (``mcp_server.build_server``), so argument validation, result
conversion and error handling are the SDK's, and the text checked is the text the client reads.
"""
from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

pytest.importorskip("mcp")

import anyio  # noqa: E402
from mcp import types  # noqa: E402
from mcp.client import Client  # noqa: E402
from mcp.server.mcpserver import MCPServer  # noqa: E402

# The two ways a client connects: the initialize handshake (protocol 2025-11-25 and earlier) and protocol 2026-07-28.
MODES = ("legacy", "2026-07-28")


def server(*, include_active: bool | None = None) -> Any:
    from auditex.mcp_server import build_server

    return build_server(MCPServer, include_active=include_active)


def bare_server() -> Any:
    from auditex.mcp_registry import build_mcp_server

    return build_mcp_server(MCPServer)


def _ask(target: Any, mode: str, request: Callable[[Client], Awaitable[Any]]) -> Any:
    async def connected() -> Any:
        async with Client(target, mode=mode) as session:
            return await request(session)

    return anyio.run(connected)


def call(target: Any, name: str, arguments: dict[str, Any], *, mode: str = "legacy") -> types.CallToolResult:
    return _ask(target, mode, lambda session: session.call_tool(name, arguments))


def listed(target: Any, *, mode: str = "legacy") -> list[types.Tool]:
    """The tools as the client lists them."""
    return _ask(target, mode, lambda session: session.list_tools()).tools


def server_version(target: Any, *, mode: str = "legacy") -> str:
    """The version the server gives a client: once at the start, or with every result on the newer protocol."""

    async def told(session: Client) -> str:
        if session.server_info is not None:
            return session.server_info.version
        result = await session.call_tool("auditex_rules_inventory", {})
        return result.model_dump(by_alias=True)["_meta"]["io.modelcontextprotocol/serverInfo"]["version"]

    return _ask(target, mode, told)


def text(result: types.CallToolResult) -> str:
    """The text content the client hands the model."""
    return "".join(block.text for block in result.content if isinstance(block, types.TextContent))


def payload(result: types.CallToolResult) -> dict[str, Any]:
    assert not result.is_error, text(result)
    return json.loads(text(result))


def wire(result: types.CallToolResult) -> str:
    """The whole JSON-RPC result as serialised for the client (text and structured content)."""
    return result.model_dump_json(by_alias=True, exclude_none=True)
