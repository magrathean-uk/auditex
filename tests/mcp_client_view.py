"""What an MCP client receives from the Auditex server: one tools/call request through the SDK's own request handler.

The server is built as ``auditex-mcp`` builds it (``mcp_server.build_server``), so argument validation, result
conversion and error handling are the SDK's, and the text checked is the text the client reads.
"""
from __future__ import annotations

import json
from typing import Any

import anyio
import pytest

pytest.importorskip("mcp")

from mcp import types  # noqa: E402
from mcp.server.fastmcp import FastMCP  # noqa: E402


def server(*, include_active: bool | None = None) -> Any:
    from auditex.mcp_registry import build_fastmcp_server, register_fastmcp_tools
    from auditex.mcp_server import tool_handlers

    target = build_fastmcp_server(FastMCP)
    register_fastmcp_tools(target, tool_handlers(), include_active=include_active)
    return target


def bare_server() -> Any:
    from auditex.mcp_registry import build_fastmcp_server

    return build_fastmcp_server(FastMCP)


def call(target: Any, name: str, arguments: dict[str, Any]) -> types.CallToolResult:
    handler = target._mcp_server.request_handlers[types.CallToolRequest]
    request = types.CallToolRequest(method="tools/call", params=types.CallToolRequestParams(name=name, arguments=arguments))
    return anyio.run(handler, request).root


def text(result: types.CallToolResult) -> str:
    """The text content the client hands the model."""
    return "".join(block.text for block in result.content if isinstance(block, types.TextContent))


def payload(result: types.CallToolResult) -> dict[str, Any]:
    assert not result.isError, text(result)
    return json.loads(text(result))


def wire(result: types.CallToolResult) -> str:
    """The whole JSON-RPC result as serialised for the client (text and structured content)."""
    return result.model_dump_json(by_alias=True, exclude_none=True)
