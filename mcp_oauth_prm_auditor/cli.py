"""CLI entrypoint for mcp-oauth-prm-auditor."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import OAuthAuditError, audit_mcp_oauth_bundle


def _demo_cases() -> List[Dict[str, Any]]:
    good_prm = {
        "resource": "https://mcp.acme.dev/api",
        "authorization_servers": ["https://auth.acme.dev"],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:tools.read", "mcp:resources.read"],
    }
    good_as = {
        "issuer": "https://auth.acme.dev",
        "code_challenge_methods_supported": ["S256"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
    }
    good_claims = {"iss": "https://auth.acme.dev", "aud": "https://mcp.acme.dev/api", "scope": "mcp:tools.read"}

    bad_prm = {
        "resource": "https://mcp.acme.dev/api",
        "authorization_servers": ["http://insecure-auth.example.com"],
        "bearer_methods_supported": ["header", "query"],
        "scopes_supported": ["*"],
    }
    bad_as = {
        "issuer": "https://other-idp.example.com",
        "code_challenge_methods_supported": ["plain"],
        "grant_types_supported": ["implicit"],
    }
    bad_claims = {"iss": "https://other-idp.example.com", "aud": "https://api.github.com"}

    return [
        {
            "label": "compliant_oauth21",
            "report": audit_mcp_oauth_bundle(good_prm, "https://mcp.acme.dev/api", good_as, good_claims).to_dict(),
        },
        {
            "label": "passthrough_and_pkce_downgrade",
            "report": audit_mcp_oauth_bundle(
                bad_prm, "https://mcp.acme.dev/api", bad_as, bad_claims, upstream_forwarded=True
            ).to_dict(),
        },
    ]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-oauth-prm-auditor",
        description="Audit MCP OAuth 2.1 Protected Resource Metadata and token binding.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in compliant and non-compliant audit demos")
    parser.add_argument("--prm", type=str, help="Path to RFC 9728 PRM JSON file")
    parser.add_argument("--server-url", type=str, help="Expected canonical MCP resource URL")
    parser.add_argument("--as-meta", type=str, help="Optional path to OAuth AS metadata JSON file")
    parser.add_argument("--token-claims", type=str, help="Optional path to decoded JWT claims JSON file")
    parser.add_argument("--upstream-forwarded", action="store_true", help="Flag if token came from raw passthrough")
    args = parser.parse_args(argv)

    if args.demo:
        print(json.dumps({"demo": True, "results": _demo_cases()}, indent=2))
        return 0

    if not args.prm:
        parser.error("Provide --prm <file.json> or --demo")

    try:
        prm = json.loads(Path(args.prm).read_text(encoding="utf-8"))
        as_meta = json.loads(Path(args.as_meta).read_text(encoding="utf-8")) if args.as_meta else None
        claims = json.loads(Path(args.token_claims).read_text(encoding="utf-8")) if args.token_claims else None
        report = audit_mcp_oauth_bundle(
            prm,
            expected_resource=args.server_url,
            as_metadata=as_meta,
            token_claims=claims,
            upstream_forwarded=args.upstream_forwarded,
        )
    except (OSError, json.JSONDecodeError, OAuthAuditError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.compliant else 1


if __name__ == "__main__":
    raise SystemExit(main())
