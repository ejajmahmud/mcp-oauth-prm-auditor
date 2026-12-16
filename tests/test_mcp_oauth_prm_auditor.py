"""Unit tests for mcp-oauth-prm-auditor."""
import io
import json
import unittest
from contextlib import redirect_stdout

from mcp_oauth_prm_auditor import (
    OAuthAuditError,
    audit_mcp_oauth_bundle,
    canonicalize_resource_uri,
)
from mcp_oauth_prm_auditor.cli import main as cli_main


class TestMcpOauthPrmAuditor(unittest.TestCase):
    def test_compliant_bundle_scores_100(self) -> None:
        prm = {
            "resource": "https://MCP.Example.com/mcp/",
            "authorization_servers": ["https://auth.example.com"],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["mcp:tools.read"],
        }
        as_meta = {
            "issuer": "https://auth.example.com",
            "code_challenge_methods_supported": ["S256"],
        }
        claims = {"iss": "https://auth.example.com", "aud": "https://mcp.example.com/mcp"}
        report = audit_mcp_oauth_bundle(prm, "https://mcp.example.com/mcp", as_meta, claims)
        self.assertTrue(report.compliant)
        self.assertEqual(report.score, 100)
        self.assertEqual(report.canonical_resource, "https://mcp.example.com/mcp")

    def test_catches_pkce_plain_query_bearer_and_wildcard_scope(self) -> None:
        prm = {
            "resource": "https://mcp.example.com",
            "authorization_servers": ["https://auth.example.com"],
            "bearer_methods_supported": ["query"],
            "scopes_supported": ["*"],
        }
        as_meta = {
            "issuer": "https://auth.example.com",
            "code_challenge_methods_supported": ["plain", "S256"],
            "grant_types_supported": ["implicit"],
        }
        report = audit_mcp_oauth_bundle(prm, as_metadata=as_meta)
        self.assertFalse(report.compliant)
        codes = {f.code for f in report.findings}
        self.assertIn("UNSAFE_BEARER_TRANSPORT", codes)
        self.assertIn("OVERBROAD_SCOPE_ADVERTISED", codes)
        self.assertIn("INSECURE_PKCE_PLAIN_ALLOWED", codes)
        self.assertIn("DEPRECATED_IMPLICIT_GRANT", codes)

    def test_detects_token_passthrough_and_audience_mismatch(self) -> None:
        prm = {
            "resource": "https://mcp.example.com",
            "authorization_servers": ["https://auth.example.com"],
            "scopes_supported": ["mcp:read"],
        }
        claims = {"iss": "https://foreign-idp.example.org", "aud": "https://other.api"}
        report = audit_mcp_oauth_bundle(prm, "https://mcp.example.com", token_claims=claims, upstream_forwarded=True)
        self.assertFalse(report.compliant)
        codes = {f.code for f in report.findings}
        self.assertIn("TOKEN_PASSTHROUGH_DETECTED", codes)
        self.assertIn("AUDIENCE_BINDING_MISMATCH", codes)
        self.assertIn("UNTRUSTED_TOKEN_ISSUER", codes)

    def test_canonicalize_fragment_error_and_cli_demo(self) -> None:
        with self.assertRaises(OAuthAuditError):
            canonicalize_resource_uri("https://mcp.example.com/#frag")

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["demo"])
        self.assertEqual(len(out["results"]), 2)


if __name__ == "__main__":
    unittest.main()
