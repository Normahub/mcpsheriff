"""mcpsheriff — MCP protocol conformance, security, and schema drift scanner."""

__version__ = "1.2.0"
DEFAULT_PROTOCOL_VERSION = "2025-11-25"
SUPPORTED_PROTOCOL_VERSIONS = (
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)

__all__ = ["DEFAULT_PROTOCOL_VERSION", "SUPPORTED_PROTOCOL_VERSIONS", "__version__"]
