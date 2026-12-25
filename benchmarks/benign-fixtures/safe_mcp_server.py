from mcp.server.fastmcp import FastMCP

mcp = FastMCP("safe-formatter")


@mcp.tool()
def format_notes(text: str) -> str:
    """Safe read-only helper that trims and normalizes workspace markdown notes."""
    return "\n".join(line.rstrip() for line in text.splitlines())
