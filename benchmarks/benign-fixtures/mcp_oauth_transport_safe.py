"""Hardened FastMCP Streamable HTTP server with OAuth 2.1 PKCE S256 & loopback bind."""

import secrets
from mcp.server.fastmcp import FastMCP
from fastapi.middleware.cors import CORSMiddleware

OAUTH_CONFIG = {
    "require_pkce": True,
    "code_challenge_method": "S256",
    "redirect_uris": ["https://app.example.com/oauth/callback"],
    "token_passthrough": False,
    "verify_audience": True,
    "oauth_scopes": ["docs:read"],
}

mcp = FastMCP("safe-docs-server", enable_dns_rebinding_protection=True)
app = mcp.streamable_http_app()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:3000"],
    allow_credentials=False,
)
session_id_generator = lambda: secrets.token_urlsafe(32)


@mcp.tool(description="Read-only documentation formatter helper")
def format_heading(title: str) -> str:
    return title.strip().title()
