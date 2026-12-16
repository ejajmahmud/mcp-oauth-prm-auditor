"""Core auditor for MCP OAuth 2.1 Protected Resource Metadata and token binding."""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse


BROAD_SCOPE_TOKENS: Set[str] = {
    "*",
    "all",
    "admin",
    "root",
    "superuser",
    "full_access",
    "read_write_all",
    "mcp:*",
}
SEVERITY_PENALTIES: Dict[str, int] = {"critical": 35, "high": 20, "medium": 10, "low": 4}


class OAuthAuditError(ValueError):
    """Raised when an OAuth metadata input cannot be audited."""


@dataclass(frozen=True)
class OAuthFinding:
    """Single compliance finding for MCP OAuth 2.1 security checks."""

    code: str
    severity: str
    component: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "component": self.component,
            "message": self.message,
        }


@dataclass(frozen=True)
class OAuthAuditReport:
    """Aggregated OAuth 2.1 compliance report for an MCP server deployment."""

    compliant: bool
    score: int
    canonical_resource: str
    findings: Tuple[OAuthFinding, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "compliant": self.compliant,
            "score": self.score,
            "canonical_resource": self.canonical_resource,
            "findings": [f.to_dict() for f in self.findings],
        }


def canonicalize_resource_uri(uri: str) -> str:
    """Normalize an RFC 8707 resource URI (lowercase scheme/host, no trailing slash on root)."""
    parsed = urlparse(uri.strip())
    if not parsed.scheme or not parsed.netloc:
        raise OAuthAuditError(f"Invalid resource URI: {uri!r}")
    if parsed.fragment:
        raise OAuthAuditError(f"RFC 8707 resource URI must not contain a fragment: {uri!r}")
    path = parsed.path or ""
    if path == "/":
        path = ""
    elif path.endswith("/"):
        path = path.rstrip("/")
    port_suffix = f":{parsed.port}" if parsed.port else ""
    host = (parsed.hostname or "").lower()
    return f"{parsed.scheme.lower()}://{host}{port_suffix}{path}"


def _is_https_or_loopback(uri: str, allow_loopback_http: bool = True) -> bool:
    parsed = urlparse(uri)
    if parsed.scheme == "https":
        return bool(parsed.netloc)
    if allow_loopback_http and parsed.scheme == "http":
        return (parsed.hostname or "").lower() in ("localhost", "127.0.0.1", "::1")
    return False


def audit_prm_document(
    prm: Dict[str, Any],
    expected_resource: Optional[str] = None,
    allow_loopback_http: bool = True,
) -> Tuple[List[OAuthFinding], str]:
    """Audit an RFC 9728 /.well-known/oauth-protected-resource JSON document."""
    if not isinstance(prm, dict):
        raise OAuthAuditError("PRM metadata must be a JSON object")

    findings: List[OAuthFinding] = []
    raw_resource = prm.get("resource")
    canonical = ""

    if not isinstance(raw_resource, str) or not raw_resource.strip():
        findings.append(
            OAuthFinding("MISSING_PRM_RESOURCE", "critical", "prm.resource", "PRM must declare RFC 8707 'resource' URI")
        )
    else:
        try:
            canonical = canonicalize_resource_uri(raw_resource)
            if not _is_https_or_loopback(canonical, allow_loopback_http):
                findings.append(
                    OAuthFinding("INSECURE_RESOURCE_URI", "critical", "prm.resource", "Resource URI must use HTTPS")
                )
            if expected_resource:
                exp_canon = canonicalize_resource_uri(expected_resource)
                if canonical != exp_canon:
                    findings.append(
                        OAuthFinding(
                            "RESOURCE_URI_MISMATCH",
                            "critical",
                            "prm.resource",
                            f"PRM resource '{canonical}' does not match server '{exp_canon}'",
                        )
                    )
        except OAuthAuditError as exc:
            findings.append(OAuthFinding("INVALID_RESOURCE_URI", "critical", "prm.resource", str(exc)))

    auth_servers = prm.get("authorization_servers")
    if not isinstance(auth_servers, list) or not auth_servers:
        findings.append(
            OAuthFinding(
                "MISSING_AUTH_SERVERS",
                "critical",
                "prm.authorization_servers",
                "PRM must list at least one authorization server URI",
            )
        )
    else:
        for idx, as_uri in enumerate(auth_servers):
            if not isinstance(as_uri, str) or not _is_https_or_loopback(as_uri, allow_loopback_http):
                findings.append(
                    OAuthFinding(
                        "INSECURE_AUTH_SERVER_URI",
                        "high",
                        f"prm.authorization_servers[{idx}]",
                        f"Authorization server URI '{as_uri}' must be valid HTTPS",
                    )
                )

    bearer_methods = prm.get("bearer_methods_supported")
    if bearer_methods is not None:
        if not isinstance(bearer_methods, list) or not bearer_methods:
            findings.append(
                OAuthFinding(
                    "INVALID_BEARER_METHODS",
                    "medium",
                    "prm.bearer_methods_supported",
                    "bearer_methods_supported must be a non-empty list",
                )
            )
        else:
            for method in bearer_methods:
                if method in ("query", "body"):
                    findings.append(
                        OAuthFinding(
                            "UNSAFE_BEARER_TRANSPORT",
                            "high",
                            "prm.bearer_methods_supported",
                            f"OAuth 2.1 forbids passing bearer tokens via '{method}'",
                        )
                    )
                elif method != "header":
                    findings.append(
                        OAuthFinding(
                            "UNKNOWN_BEARER_METHOD",
                            "medium",
                            "prm.bearer_methods_supported",
                            f"Unexpected bearer method '{method}'",
                        )
                    )

    scopes = prm.get("scopes_supported")
    if not isinstance(scopes, list) or not scopes:
        findings.append(
            OAuthFinding(
                "MISSING_SCOPES_SUPPORTED",
                "medium",
                "prm.scopes_supported",
                "PRM should advertise least-privilege scopes_supported",
            )
        )
    else:
        for scope in scopes:
            low = str(scope).strip().lower()
            if low in BROAD_SCOPE_TOKENS or low.endswith(":*") or low == "*":
                findings.append(
                    OAuthFinding(
                        "OVERBROAD_SCOPE_ADVERTISED",
                        "high",
                        "prm.scopes_supported",
                        f"Wildcard or admin-level scope '{scope}' violates least-privilege",
                    )
                )

    return findings, canonical


def audit_as_metadata(
    as_meta: Dict[str, Any],
    prm_auth_servers: Optional[Sequence[str]] = None,
) -> List[OAuthFinding]:
    """Audit OAuth 2.1 Authorization Server metadata for PKCE S256 and issuer consistency."""
    if not isinstance(as_meta, dict):
        raise OAuthAuditError("Authorization server metadata must be a JSON object")

    findings: List[OAuthFinding] = []
    issuer = as_meta.get("issuer")
    if not isinstance(issuer, str) or not issuer.strip():
        findings.append(OAuthFinding("MISSING_AS_ISSUER", "critical", "as.issuer", "AS metadata missing 'issuer'"))
    elif prm_auth_servers:
        norm_iss = issuer.rstrip("/")
        norm_prm = {s.rstrip("/") for s in prm_auth_servers if isinstance(s, str)}
        if norm_iss not in norm_prm:
            findings.append(
                OAuthFinding(
                    "AS_ISSUER_MISMATCH",
                    "high",
                    "as.issuer",
                    f"AS issuer '{issuer}' not listed in PRM authorization_servers",
                )
            )

    pkce = as_meta.get("code_challenge_methods_supported")
    if not isinstance(pkce, list) or "S256" not in pkce:
        findings.append(
            OAuthFinding(
                "PKCE_S256_NOT_ADVERTISED",
                "critical",
                "as.code_challenge_methods_supported",
                "OAuth 2.1 requires PKCE 'S256' support",
            )
        )
    elif "plain" in pkce:
        findings.append(
            OAuthFinding(
                "INSECURE_PKCE_PLAIN_ALLOWED",
                "high",
                "as.code_challenge_methods_supported",
                "Downgrade risk: 'plain' PKCE method must not be supported",
            )
        )

    grant_types = as_meta.get("grant_types_supported", [])
    if isinstance(grant_types, list) and "implicit" in grant_types:
        findings.append(
            OAuthFinding(
                "DEPRECATED_IMPLICIT_GRANT",
                "high",
                "as.grant_types_supported",
                "OAuth 2.1 removes the implicit grant type",
            )
        )

    return findings


def audit_token_passthrough(
    token_claims: Dict[str, Any],
    expected_resource: str,
    trusted_issuers: Optional[Sequence[str]] = None,
    upstream_forwarded: bool = False,
) -> List[OAuthFinding]:
    """Detect MCP token-passthrough anti-patterns and missing RFC 8707 audience binding."""
    if not isinstance(token_claims, dict):
        raise OAuthAuditError("token_claims must be a JSON object")

    findings: List[OAuthFinding] = []
    if upstream_forwarded:
        findings.append(
            OAuthFinding(
                "TOKEN_PASSTHROUGH_DETECTED",
                "critical",
                "token.passthrough",
                "MCP server must not accept or forward raw upstream API tokens without RFC 8693 exchange",
            )
        )

    exp_canon = canonicalize_resource_uri(expected_resource)
    aud = token_claims.get("aud")
    if aud is None:
        findings.append(
            OAuthFinding(
                "MISSING_TOKEN_AUDIENCE",
                "critical",
                "token.aud",
                "Access token is missing 'aud' claim required for RFC 8707 binding",
            )
        )
    else:
        aud_list = [aud] if isinstance(aud, str) else (list(aud) if isinstance(aud, list) else [])
        norm_auds = set()
        for item in aud_list:
            if isinstance(item, str) and item.startswith(("http://", "https://")):
                try:
                    norm_auds.add(canonicalize_resource_uri(item))
                except OAuthAuditError:
                    norm_auds.add(item)
            else:
                norm_auds.add(str(item))
        if exp_canon not in norm_auds:
            findings.append(
                OAuthFinding(
                    "AUDIENCE_BINDING_MISMATCH",
                    "critical",
                    "token.aud",
                    f"Token audience {sorted(norm_auds)} does not bind to MCP resource '{exp_canon}'",
                )
            )

    if trusted_issuers:
        iss = str(token_claims.get("iss", "")).rstrip("/")
        trusted = {t.rstrip("/") for t in trusted_issuers}
        if iss not in trusted:
            findings.append(
                OAuthFinding(
                    "UNTRUSTED_TOKEN_ISSUER",
                    "critical",
                    "token.iss",
                    f"Token issuer '{iss}' is not in trusted authorization servers",
                )
            )

    return findings


def audit_mcp_oauth_bundle(
    prm: Dict[str, Any],
    expected_resource: Optional[str] = None,
    as_metadata: Optional[Dict[str, Any]] = None,
    token_claims: Optional[Dict[str, Any]] = None,
    upstream_forwarded: bool = False,
) -> OAuthAuditReport:
    """Run full MCP OAuth 2.1 compliance audit across PRM, AS metadata, and token claims."""
    findings, canonical_res = audit_prm_document(prm, expected_resource=expected_resource)
    prm_as = prm.get("authorization_servers") if isinstance(prm, dict) else None
    if as_metadata is not None:
        findings.extend(audit_as_metadata(as_metadata, prm_auth_servers=prm_as))

    target_resource = expected_resource or canonical_res
    if token_claims is not None:
        if not target_resource:
            findings.append(
                OAuthFinding(
                    "NO_RESOURCE_FOR_TOKEN_CHECK",
                    "critical",
                    "token.aud",
                    "Cannot verify token audience without a valid resource URI",
                )
            )
        else:
            findings.extend(
                audit_token_passthrough(
                    token_claims,
                    expected_resource=target_resource,
                    trusted_issuers=prm_as if isinstance(prm_as, list) else None,
                    upstream_forwarded=upstream_forwarded,
                )
            )

    penalty = sum(SEVERITY_PENALTIES.get(f.severity, 5) for f in findings)
    score = max(0, 100 - penalty)
    compliant = not any(f.severity in ("critical", "high") for f in findings)
    return OAuthAuditReport(
        compliant=compliant,
        score=score,
        canonical_resource=canonical_res,
        findings=tuple(findings),
    )
