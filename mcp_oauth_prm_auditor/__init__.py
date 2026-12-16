"""MCP OAuth PRM Auditor: RFC 9728 PRM, RFC 8707 audience, PKCE S256, and passthrough auditor."""
from .core import (
    BROAD_SCOPE_TOKENS,
    OAuthAuditError,
    OAuthAuditReport,
    OAuthFinding,
    audit_as_metadata,
    audit_mcp_oauth_bundle,
    audit_prm_document,
    audit_token_passthrough,
    canonicalize_resource_uri,
)

__version__ = "0.1.0"
__all__ = [
    "BROAD_SCOPE_TOKENS",
    "OAuthAuditError",
    "OAuthAuditReport",
    "OAuthFinding",
    "audit_as_metadata",
    "audit_mcp_oauth_bundle",
    "audit_prm_document",
    "audit_token_passthrough",
    "canonicalize_resource_uri",
]
