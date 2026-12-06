"""Core data models, severity ranking, rule catalog, and dependency resolver."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from mcpsheriff.security.sanitize import SecretRedactor
    from mcpsheriff.transport.base import AsyncMcpSession

Severity = Literal["critical", "high", "medium", "low", "info"]
Status = Literal["pass", "fail", "skip", "error"]

SEVERITY_RANK: dict[Severity, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

FAIL_THRESHOLD_RANK: dict[Literal["critical", "high", "medium", "low"], int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}


DEFAULT_HELP_BASE_URL = "https://github.com/normahubcc/mcpsheriff/blob/main/docs/rules.md"


def rule_help_uri(rule_id: str) -> str:
    """Returns canonical documentation anchor URL for a rule ID."""
    return f"{DEFAULT_HELP_BASE_URL}#{rule_id.lower()}"


def compute_grade(score: int, *, applicable: int, failed: int, errors: int) -> str:
    """Computes a letter grade from 0..100 score and verdict counts."""
    if applicable <= 0:
        return "N/A"
    if score == 100 and failed == 0 and errors == 0:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 50:
        return "D"
    return "F"


RuleCategory = Literal[
    "protocol",
    "schema",
    "http",
    "security",
    "drift",
    "auth",
    "skills",
    "hooks",
    "supply-chain",
    "policy",
]


@dataclass(frozen=True, slots=True)
class RuleSpec:
    name: str
    rule_id: str
    category: RuleCategory
    default_severity: Severity
    title: str
    prerequisites: tuple[str, ...] = ()
    help_uri: str = ""

    def __post_init__(self) -> None:
        if not self.help_uri:
            object.__setattr__(self, "help_uri", rule_help_uri(self.rule_id))


RULE_SPECS: tuple[RuleSpec, ...] = (
    RuleSpec(
        name="handshake",
        rule_id="MCP-PROTO-001",
        category="protocol",
        default_severity="critical",
        title="Initialize handshake & capabilities contract",
    ),
    RuleSpec(
        name="tools.list",
        rule_id="MCP-PROTO-002",
        category="protocol",
        default_severity="high",
        title="tools/list pagination, uniqueness, and SEP-986 names",
        prerequisites=("handshake",),
    ),
    RuleSpec(
        name="tools.determinism",
        rule_id="MCP-PROTO-009",
        category="protocol",
        default_severity="low",
        title="tools/list returns deterministic tool order (2026-07-28 prompt-cache rule)",
        prerequisites=("tools.list",),
    ),
    RuleSpec(
        name="tools.schema",
        rule_id="MCP-SCHEMA-001",
        category="schema",
        default_severity="high",
        title="JSON Schema validation of inputSchema and outputSchema",
        prerequisites=("tools.list",),
    ),
    RuleSpec(
        name="tools.provider_compat",
        rule_id="MCP-SCHEMA-002",
        category="schema",
        default_severity="medium",
        title="LLM provider schema compatibility (items on arrays, combinators)",
        prerequisites=("tools.list",),
    ),
    RuleSpec(
        name="tools.annotations",
        rule_id="MCP-SCHEMA-003",
        category="schema",
        default_severity="medium",
        title="ToolAnnotations type and semantic consistency",
        prerequisites=("tools.list",),
    ),
    RuleSpec(
        name="tools.unknown",
        rule_id="MCP-PROTO-003",
        category="protocol",
        default_severity="high",
        title="Unknown tool rejection (-32602 or valid CallToolResult isError)",
        prerequisites=("tools.list",),
    ),
    RuleSpec(
        name="resources.list",
        rule_id="MCP-PROTO-004",
        category="protocol",
        default_severity="high",
        title="resources/list and resources/templates/list contract",
        prerequisites=("handshake",),
    ),
    RuleSpec(
        name="prompts.list",
        rule_id="MCP-PROTO-005",
        category="protocol",
        default_severity="high",
        title="prompts/list contract and argument definitions",
        prerequisites=("handshake",),
    ),
    RuleSpec(
        name="errors.recovery",
        rule_id="MCP-PROTO-007",
        category="protocol",
        default_severity="high",
        title="Unknown method returns JSON-RPC -32601 and server recovers",
        prerequisites=("handshake",),
    ),
    RuleSpec(
        name="latency",
        rule_id="MCP-PROTO-008",
        category="protocol",
        default_severity="medium",
        title="Control-plane response latency within budget",
        prerequisites=("handshake",),
    ),
    RuleSpec(
        name="http.origin",
        rule_id="MCP-HTTP-001",
        category="http",
        default_severity="high",
        title="Streamable HTTP Origin validation & CORS DNS-rebinding guard",
        prerequisites=("handshake",),
    ),
    RuleSpec(
        name="http.host_header",
        rule_id="MCP-HTTP-006",
        category="http",
        default_severity="high",
        title="Local/private HTTP server rejects spoofed Host header (DNS rebinding guard)",
        prerequisites=("handshake",),
    ),
    RuleSpec(
        name="http.protocol_version",
        rule_id="MCP-HTTP-002",
        category="http",
        default_severity="medium",
        title="MCP-Protocol-Version header validation",
        prerequisites=("handshake",),
    ),
    RuleSpec(
        name="http.notifications",
        rule_id="MCP-HTTP-003",
        category="http",
        default_severity="medium",
        title="notifications/initialized returns HTTP 202 Accepted",
        prerequisites=("handshake",),
    ),
    RuleSpec(
        name="http.session",
        rule_id="MCP-HTTP-004",
        category="http",
        default_severity="medium",
        title="Mcp-Session-Id format and unknown session 404 handling",
        prerequisites=("handshake",),
    ),
    RuleSpec(
        name="http.tls",
        rule_id="MCP-HTTP-005",
        category="http",
        default_severity="high",
        title="Non-loopback HTTP transport uses HTTPS",
        prerequisites=("handshake",),
    ),
    RuleSpec(
        name="http.oauth_metadata",
        rule_id="MCP-AUTH-001",
        category="auth",
        default_severity="medium",
        title="OAuth 2.1 RFC 9728 Protected Resource Metadata on HTTP 401",
        prerequisites=(),
    ),
    RuleSpec(
        name="resources.traversal",
        rule_id="MCP-SEC-003",
        category="security",
        default_severity="critical",
        title="Active path-traversal check on resources/read (--active-security)",
        prerequisites=("resources.list",),
    ),
    RuleSpec(
        name="tools.poisoning",
        rule_id="MCP-SEC-001",
        category="security",
        default_severity="critical",
        title="Prompt injection, tool poisoning, and invisible Unicode scan",
        prerequisites=("tools.list", "resources.list", "prompts.list"),
    ),
    RuleSpec(
        name="tools.leaks",
        rule_id="MCP-SEC-002",
        category="security",
        default_severity="critical",
        title="Credential and stack-trace leakage scan",
        prerequisites=("tools.list", "resources.list", "prompts.list"),
    ),
    RuleSpec(
        name="stdout.hygiene",
        rule_id="MCP-PROTO-006",
        category="protocol",
        default_severity="high",
        title="Stdio stdout carries strict JSON-RPC 2.0 frames only",
        prerequisites=("handshake",),
    ),
    RuleSpec(
        name="schema.snapshot",
        rule_id="MCP-DRIFT-001",
        category="drift",
        default_severity="high",
        title="Structural schema drift & rug-pull description hash comparison",
        prerequisites=("tools.list", "resources.list", "prompts.list"),
    ),
)

RULE_BY_NAME: dict[str, RuleSpec] = {spec.name: spec for spec in RULE_SPECS}
RULE_BY_ID: dict[str, RuleSpec] = {spec.rule_id: spec for spec in RULE_SPECS}
CHECK_ORDER: tuple[str, ...] = tuple(
    spec.name for spec in RULE_SPECS if spec.name != "schema.snapshot"
)

PROFILE_IGNORES: dict[Literal["strict", "ci", "security"], frozenset[str]] = {
    "strict": frozenset(),
    "ci": frozenset({"http.protocol_version", "resources.traversal"}),
    "security": frozenset({"latency"}),
}


@dataclass(frozen=True, slots=True)
class CheckResult:
    name: str
    rule_id: str
    status: Status
    severity: Severity
    message: str
    duration_ms: float = 0.0
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "rule_id": self.rule_id,
            "status": self.status,
            "severity": self.severity,
            "message": self.message,
            "duration_ms": round(self.duration_ms, 2),
            "details": self.details,
        }


@dataclass(slots=True)
class RunContext:
    session: AsyncMcpSession
    timeout: float
    latency_budget_ms: int
    redactor: SecretRedactor
    extra_headers: dict[str, str] = field(default_factory=dict)
    active_security: bool = False
    protocol_version: str = ""
    requested_protocol_version: str = "2025-11-25"
    server_info: dict[str, Any] = field(default_factory=dict)
    instructions: str = ""
    capabilities: dict[str, Any] = field(default_factory=dict)
    init_notification_status: int | None = None
    auth_required: bool = False
    auth_status_code: int | None = None
    auth_headers: dict[str, str] = field(default_factory=dict)
    tools: list[dict[str, Any]] = field(default_factory=list)
    resources: list[dict[str, Any]] = field(default_factory=list)
    resource_templates: list[dict[str, Any]] = field(default_factory=list)
    prompts: list[dict[str, Any]] = field(default_factory=list)
    observed_messages: list[str] = field(default_factory=list)


_SCORE_DEDUCTION: dict[Severity, int] = {
    "critical": 30,
    "high": 18,
    "medium": 10,
    "low": 4,
    "info": 0,
}


@dataclass(slots=True)
class RunReport:
    target: str
    transport: str
    protocol_version: str
    server_info: dict[str, Any]
    capabilities: dict[str, Any]
    results: list[CheckResult]
    duration_ms: float
    discovered_tools: list[dict[str, str]] = field(default_factory=list)

    @property
    def applicable_count(self) -> int:
        return sum(1 for r in self.results if r.status != "skip")

    @property
    def score(self) -> int:
        if self.applicable_count == 0:
            return 0
        raw = 100
        for r in self.results:
            if r.status == "error":
                raw -= 30
            elif r.status == "fail":
                raw -= _SCORE_DEDUCTION.get(r.severity, 0)
        return max(0, min(100, raw))

    @property
    def grade(self) -> str:
        failed = sum(1 for r in self.results if r.status == "fail")
        errors = sum(1 for r in self.results if r.status == "error")
        return compute_grade(
            self.score,
            applicable=self.applicable_count,
            failed=failed,
            errors=errors,
        )

    @property
    def summary(self) -> dict[str, int]:
        return {
            "total": len(self.results),
            "applicable": self.applicable_count,
            "passed": sum(1 for r in self.results if r.status == "pass"),
            "failed": sum(1 for r in self.results if r.status == "fail"),
            "skipped": sum(1 for r in self.results if r.status == "skip"),
            "errors": sum(1 for r in self.results if r.status == "error"),
            "score": self.score,
        }

    def should_fail(self, fail_on: Literal["critical", "high", "medium", "low"]) -> bool:
        threshold = FAIL_THRESHOLD_RANK[fail_on]
        return any(
            r.status == "error" or (r.status == "fail" and SEVERITY_RANK[r.severity] >= threshold)
            for r in self.results
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "2",
            "target": self.target,
            "transport": self.transport,
            "protocol_version": self.protocol_version,
            "server_info": self.server_info,
            "capabilities": self.capabilities,
            "duration_ms": round(self.duration_ms, 2),
            "score": self.score,
            "grade": self.grade,
            "summary": self.summary,
            "results": [r.to_dict() for r in self.results],
        }


def resolve_rule_name(token: str) -> str:
    cleaned = token.strip()
    if cleaned in RULE_BY_NAME:
        return cleaned
    upper = cleaned.upper()
    if upper in RULE_BY_ID:
        return RULE_BY_ID[upper].name
    raise ValueError(f"Unknown check or rule ID: {token!r}")


def resolve_selected_checks(
    only: list[str] | None = None,
    ignore: list[str] | None = None,
    *,
    snapshot_enabled: bool = False,
) -> tuple[list[str], bool]:
    """Resolves ordered checks to execute plus whether this is a partial run."""
    ignored_set = {resolve_rule_name(item) for item in (ignore or []) if item.strip()}
    snapshot_prereqs = frozenset(
        {"handshake", "tools.list", "resources.list", "prompts.list"}
    )

    if not only:
        selected = [name for name in CHECK_ORDER if name not in ignored_set]
        is_partial = not snapshot_prereqs.issubset(set(selected))
        if snapshot_enabled and "schema.snapshot" not in ignored_set:
            selected.append("schema.snapshot")
        return selected, is_partial

    requested = [resolve_rule_name(item) for item in only if item.strip()]
    needed: set[str] = set()

    def add_with_deps(name: str) -> None:
        if name in needed:
            return
        for dep in RULE_BY_NAME[name].prerequisites:
            add_with_deps(dep)
        needed.add(name)

    for name in requested:
        add_with_deps(name)

    requested_set = set(requested)
    needed -= ignored_set - requested_set
    if "handshake" not in needed:
        needed.add("handshake")

    ordered_pool = [*CHECK_ORDER, "schema.snapshot"]
    selected = [name for name in ordered_pool if name in needed]
    is_partial = not snapshot_prereqs.issubset(set(selected))
    if (
        snapshot_enabled
        and "schema.snapshot" not in ignored_set
        and "schema.snapshot" not in selected
    ):
        selected.append("schema.snapshot")
    return selected, is_partial
