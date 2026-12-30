"""Adversarial and branch-complete tests for Day 4 constraint enforcement."""

from __future__ import annotations

import pytest

from agent_gate.policy import (
    Decision,
    Policy,
    PolicyRule,
    ToolCallRequest,
    evaluate,
)
from agent_gate.policy.evaluator import (
    REASON_CONSTRAINT_VIOLATION,
    REASON_MATCHED_ALLOW,
    REASON_MATCHED_APPROVAL,
    REASON_WRITE_REQUIRES_APPROVAL,
)

SENTINEL_VALUE = "FAKE_SECRET_DO_NOT_LEAK"


def _req(tool: str, arguments: dict[str, object]) -> ToolCallRequest:
    return ToolCallRequest(agent_id="demo-agent", tool=tool, arguments=arguments)


# ---------------------------------------------------------------------------
# Path constraints
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("allowed_paths", "arguments"),
    [
        (["./sandbox"], {"path": "sandbox"}),
        (["./sandbox"], {"path": "sandbox/note.txt"}),
        (["./sandbox"], {"path": "sandbox/sub/file.txt", "encoding": "utf-8"}),
        (["/data/app"], {"path": "/data/app"}),
        (["/data/app"], {"path": "/data/app/report.csv"}),
        (["/"], {"path": "/"}),
        (["/"], {"path": "/etc/hosts"}),
        (["/data/app", "/scratch/work"], {"paths": ["/data/app/a.txt", "/scratch/work/b.txt"]}),
    ],
)
def test_allowed_paths_accepts_canonical_paths_inside_roots(
    allowed_paths: list[str],
    arguments: dict[str, object],
) -> None:
    policy = Policy(
        rules=[
            PolicyRule(id="r-path", tool="read_file", action="allow", allowed_paths=allowed_paths)
        ]
    )

    decision = evaluate(policy, _req("read_file", arguments))

    assert decision == Decision(action="allow", rule_id="r-path", reason=REASON_MATCHED_ALLOW)


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        " sandbox/note.txt",
        "sandbox/note.txt ",
        "./sandbox/note.txt",
        "sandbox/./note.txt",
        "sandbox/../etc/passwd",
        "sandbox/sub/../note.txt",
        "../sandbox/note.txt",
        "sandbox-secret/note.txt",
        "/data/app-secret",
        "/data/app-secret/file.txt",
        "//data/app",
        "/data//app/file.txt",
        "/data/app/",
        "sandbox/",
        "sandbox\\note.txt",
        "/data/app\\..\\etc/passwd",
        "C:/data/app",
        "sandbox/file.txt:stream",
        "sandbox/note\x00.txt",
        "sandbox/note\n.txt",
        "sandbox/note\x7f.txt",
        "sandbox/%2e%2e/etc/passwd",
        "sandbox/%252e%252e/etc/passwd",
        "sandbox/%2fnote.txt",
        "sandbox/%00note.txt",
        "sandbox/file.",
        "sandbox/file ",
        "sandbox./note.txt",
        "sandbox /note.txt",
        "/sandbox/note.txt",
        "data/app/file.txt",
    ],
)
def test_allowed_paths_rejects_adversarial_and_non_canonical_paths(bad_path: str) -> None:
    policy = Policy(
        rules=[
            PolicyRule(
                id="r-path",
                tool="read_file",
                action="allow",
                allowed_paths=["./sandbox", "/data/app"],
            )
        ]
    )

    decision = evaluate(policy, _req("read_file", {"path": bad_path}))

    assert decision == Decision(
        action="deny",
        rule_id="r-path",
        reason=REASON_CONSTRAINT_VIOLATION,
    )


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"path": None},
        {"path": 123},
        {"path": True},
        {"paths": []},
        {"paths": ["sandbox/ok.txt", 42]},
        {"paths": ["sandbox/ok.txt", "sandbox/../etc/passwd"]},
        {"path": "sandbox/ok.txt", "paths": ["sandbox/other.txt", "/etc/passwd"]},
    ],
)
def test_allowed_paths_rejects_missing_wrong_type_or_partial_list(
    arguments: dict[str, object],
) -> None:
    policy = Policy(
        rules=[
            PolicyRule(id="r-path", tool="read_file", action="allow", allowed_paths=["./sandbox"])
        ]
    )

    decision = evaluate(policy, _req("read_file", arguments))

    assert decision == Decision(
        action="deny",
        rule_id="r-path",
        reason=REASON_CONSTRAINT_VIOLATION,
    )


def test_allowed_paths_fails_closed_when_policy_patterns_are_invalid() -> None:
    policy = Policy(
        rules=[
            PolicyRule(
                id="bad-pol",
                tool="read_file",
                action="allow",
                allowed_paths=["../escape", "/data/app/", "./"],
            )
        ]
    )

    decision = evaluate(policy, _req("read_file", {"path": "sandbox/a.txt"}))

    assert decision == Decision(
        action="deny",
        rule_id="bad-pol",
        reason=REASON_CONSTRAINT_VIOLATION,
    )


# ---------------------------------------------------------------------------
# Domain & URL constraints
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("allowed_domains", "arguments"),
    [
        (["example.com"], {"url": "https://example.com/path?q=1"}),
        (["example.com"], {"url": "HTTP://EXAMPLE.COM:8080/status"}),
        (["example.com"], {"urls": ["https://example.com/a", "http://example.com:80/b"]}),
        (["example.com"], {"domain": "example.com"}),
        (["example.com"], {"host": "EXAMPLE.COM"}),
        (["example.com"], {"url": "https://example.com/a", "host": "example.com"}),
        (["*.example.com"], {"url": "https://api.example.com/v1"}),
        (["*.example.com"], {"domain": "a.b.example.com"}),
    ],
)
def test_allowed_domains_accepts_valid_urls_and_bare_hosts(
    allowed_domains: list[str],
    arguments: dict[str, object],
) -> None:
    policy = Policy(
        rules=[
            PolicyRule(
                id="r-dom",
                tool="http_get",
                action="allow",
                allowed_domains=allowed_domains,
            )
        ]
    )

    decision = evaluate(policy, _req("http_get", arguments))

    assert decision == Decision(action="allow", rule_id="r-dom", reason=REASON_MATCHED_ALLOW)


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "example.com",
        "ftp://example.com/file",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://",
        "https://evil-example.com/",
        "https://notexample.com/",
        "https://example.com.evil.com/",
        "https://example.com@evil.com/",
        "https://user:pass@example.com/",
        "https://@example.com/",
        "https://example.com./",
        "https://example.com:/",
        "https://example.com:0/",
        "https://example.com:65536/",
        "https://example.com:abc/",
        "https://example.com:80:80/",
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://2130706433/",
        "https://0x7f000001/",
        "https://0x7f.0x0.0x0.0x1/",
        "https://0177.0.0.1/",
        "https://localhost/",
        "https://example.com\t/a",
        "https://example.com\n/a",
        "https://example.com\r/a",
        " https://example.com/",
        "https://example.com/a\x00b",
        "https://example.com\\@evil.com",
        "https://\u0435xample.com/",  # Cyrillic small letter ie homograph
        "https://example\u3002com/",  # fullwidth dot
    ],
)
def test_allowed_domains_rejects_adversarial_urls(bad_url: str) -> None:
    policy = Policy(
        rules=[
            PolicyRule(
                id="r-dom",
                tool="http_get",
                action="allow",
                allowed_domains=["example.com", "*.example.com"],
            )
        ]
    )

    decision = evaluate(policy, _req("http_get", {"url": bad_url}))

    assert decision == Decision(
        action="deny",
        rule_id="r-dom",
        reason=REASON_CONSTRAINT_VIOLATION,
    )


@pytest.mark.parametrize(
    "bad_host",
    [
        "",
        "https://example.com",
        "example.com:443",
        "example.com/path",
        "user@example.com",
        "example.com.",
        ".example.com",
        "evil-example.com",
        "127.0.0.1",
        "0x7f.0x0.0x0.0x1",
        "localhost",
        "example.com ",
        "example.com\n",
        "\u0435xample.com",
        ("a" * 64) + ".com",
        ("a." * 127) + "com",
    ],
)
def test_allowed_domains_rejects_invalid_bare_hosts(bad_host: str) -> None:
    policy = Policy(
        rules=[
            PolicyRule(id="r-dom", tool="http_get", action="allow", allowed_domains=["example.com"])
        ]
    )

    decision = evaluate(policy, _req("http_get", {"host": bad_host}))

    assert decision == Decision(
        action="deny",
        rule_id="r-dom",
        reason=REASON_CONSTRAINT_VIOLATION,
    )


def test_wildcard_domain_does_not_match_apex_domain() -> None:
    policy = Policy(
        rules=[
            PolicyRule(
                id="r-wild-dom",
                tool="http_get",
                action="allow",
                allowed_domains=["*.example.com"],
            )
        ]
    )

    assert evaluate(policy, _req("http_get", {"url": "https://example.com/"})) == Decision(
        action="deny",
        rule_id="r-wild-dom",
        reason=REASON_CONSTRAINT_VIOLATION,
    )
    assert evaluate(policy, _req("http_get", {"domain": "example.com"})) == Decision(
        action="deny",
        rule_id="r-wild-dom",
        reason=REASON_CONSTRAINT_VIOLATION,
    )
    assert evaluate(policy, _req("http_get", {"url": "https://sub.example.com/"})).action == "allow"


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"url": 123},
        {"urls": []},
        {"urls": ["https://example.com", "https://evil.com"]},
        {"host": None},
        {"hosts": []},
        {"hosts": ["example.com", "evil.com"]},
        {"url": "https://example.com", "host": "evil.com"},
    ],
)
def test_allowed_domains_rejects_missing_wrong_type_or_partial_list(
    arguments: dict[str, object],
) -> None:
    policy = Policy(
        rules=[
            PolicyRule(id="r-dom", tool="http_get", action="allow", allowed_domains=["example.com"])
        ]
    )

    assert evaluate(policy, _req("http_get", arguments)).action == "deny"


@pytest.mark.parametrize(
    "bad_pattern",
    [
        "bad domain",
        "*.localhost",
        "*.",
        "127.0.0.1",
        "example.com.",
    ],
)
def test_allowed_domains_fails_closed_on_invalid_policy_pattern(bad_pattern: str) -> None:
    policy = Policy(
        rules=[
            PolicyRule(id="r-dom", tool="http_get", action="allow", allowed_domains=[bad_pattern])
        ]
    )

    assert evaluate(policy, _req("http_get", {"domain": "example.com"})).action == "deny"


# ---------------------------------------------------------------------------
# Recipient constraints
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("allowed_recipients", "arguments"),
    [
        (["@example.com"], {"to": "alice@example.com", "subject": "Hi", "body": "Hello"}),
        (["@example.com"], {"to": ["alice@example.com", "bob@EXAMPLE.COM"]}),
        (
            ["@example.com"],
            {"to": "alice@example.com", "cc": ["carol@example.com"], "bcc": "dave@example.com"},
        ),
        (["alice@example.com"], {"to": "ALICE@EXAMPLE.COM"}),
    ],
)
def test_allowed_recipients_accepts_valid_addresses(
    allowed_recipients: list[str],
    arguments: dict[str, object],
) -> None:
    policy = Policy(
        rules=[
            PolicyRule(
                id="r-mail",
                tool="send_email",
                action="needs_approval",
                allowed_recipients=allowed_recipients,
            )
        ]
    )

    decision = evaluate(policy, _req("send_email", arguments))

    assert decision == Decision(
        action="needs_approval",
        rule_id="r-mail",
        reason=REASON_MATCHED_APPROVAL,
    )


@pytest.mark.parametrize(
    "bad_recipient",
    [
        "",
        "alice",
        "@example.com",
        "alice@",
        "alice@bob@example.com",
        "alice@evil-example.com",
        "alice@example.com.",
        "alice@127.0.0.1",
        "alice@example.com, bob@evil.com",
        "alice@example.com;bob@example.com",
        "Alice <alice@example.com>",
        "alice@example.com\r\nBcc: evil@evil.com",
        " alice@example.com",
        "alice@example.com ",
        ".alice@example.com",
        "alice..bob@example.com",
        ("a" * 65) + "@example.com",
        "alice@\u0435xample.com",
    ],
)
def test_allowed_recipients_rejects_malformed_and_injected_addresses(bad_recipient: str) -> None:
    policy = Policy(
        rules=[
            PolicyRule(
                id="r-mail",
                tool="send_email",
                action="needs_approval",
                allowed_recipients=["@example.com", "alice@example.com"],
            )
        ]
    )

    decision = evaluate(policy, _req("send_email", {"to": bad_recipient}))

    assert decision == Decision(
        action="deny",
        rule_id="r-mail",
        reason=REASON_CONSTRAINT_VIOLATION,
    )


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"subject": "no recipient"},
        {"to": None},
        {"to": []},
        {"to": ["alice@example.com", "evil@evil.com"]},
        {"to": "alice@example.com", "cc": "evil@evil.com"},
        {"to": "alice@example.com", "bcc": ["ok@example.com", "evil@evil.com"]},
    ],
)
def test_allowed_recipients_rejects_missing_wrong_type_or_disallowed_cc_bcc(
    arguments: dict[str, object],
) -> None:
    policy = Policy(
        rules=[
            PolicyRule(
                id="r-mail",
                tool="send_email",
                action="needs_approval",
                allowed_recipients=["@example.com"],
            )
        ]
    )

    assert evaluate(policy, _req("send_email", arguments)).action == "deny"


@pytest.mark.parametrize("bad_pattern", ["bad pattern", "@127.0.0.1", "not-an-email"])
def test_allowed_recipients_fails_closed_on_invalid_policy_pattern(bad_pattern: str) -> None:
    policy = Policy(
        rules=[
            PolicyRule(
                id="r-mail",
                tool="send_email",
                action="needs_approval",
                allowed_recipients=[bad_pattern],
            )
        ]
    )

    assert evaluate(policy, _req("send_email", {"to": "alice@example.com"})).action == "deny"


# ---------------------------------------------------------------------------
# Argument constraints (forbidden_args, allowed_args) & unknown keys
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("key", ["bcc", "BCC", " bcc ", "\tBcC\n"])
def test_forbidden_args_matches_casefolded_and_stripped_keys(key: str) -> None:
    policy = Policy(
        rules=[
            PolicyRule(
                id="r-forbid",
                tool="send_email",
                action="allow",
                forbidden_args=["bcc"],
            )
        ]
    )

    decision = evaluate(policy, _req("send_email", {key: None}))

    assert decision == Decision(
        action="deny",
        rule_id="r-forbid",
        reason=REASON_CONSTRAINT_VIOLATION,
    )


def test_allowed_args_enforces_exact_string_membership() -> None:
    policy = Policy(
        rules=[
            PolicyRule(
                id="r-args",
                tool="http_get",
                action="allow",
                allowed_args={"method": ["GET", "HEAD"]},
            )
        ]
    )

    assert evaluate(policy, _req("http_get", {"method": "GET"})).action == "allow"
    assert evaluate(policy, _req("http_get", {})).action == "deny"
    assert evaluate(policy, _req("http_get", {"method": "POST"})).action == "deny"
    assert evaluate(policy, _req("http_get", {"method": 1})).action == "deny"
    assert evaluate(policy, _req("http_get", {"method": ["GET"]})).action == "deny"

    empty_allowed = Policy(
        rules=[
            PolicyRule(id="r-empty", tool="http_get", action="allow", allowed_args={"method": []})
        ]
    )
    assert evaluate(empty_allowed, _req("http_get", {"method": "GET"})).action == "deny"


@pytest.mark.parametrize(
    ("rule", "request_obj"),
    [
        (
            PolicyRule(id="u1", tool="read_file", action="allow", allowed_paths=["./sandbox"]),
            _req("read_file", {"path": "sandbox/a.txt", "extra": "nope"}),
        ),
        (
            PolicyRule(id="u2", tool="http_get", action="allow", allowed_domains=["example.com"]),
            _req("http_get", {"url": "https://example.com", "proxy": "http://evil.com"}),
        ),
        (
            PolicyRule(
                id="u3", tool="send_email", action="allow", allowed_recipients=["@example.com"]
            ),
            _req("send_email", {"to": "a@example.com", "reply_to": "evil@evil.com"}),
        ),
        (
            PolicyRule(id="u4", tool="*", action="allow", allowed_paths=["./sandbox"]),
            _req("read_file", {"path": "sandbox/a.txt"}),
        ),
        (
            PolicyRule(id="u5", tool="custom_tool", action="allow", allowed_paths=["./sandbox"]),
            _req("custom_tool", {"path": "sandbox/a.txt"}),
        ),
        (
            PolicyRule(id="u6", tool="read_file", action="allow", allowed_domains=["example.com"]),
            _req("read_file", {"path": "sandbox/a.txt"}),
        ),
    ],
)
def test_unknown_keys_wildcard_and_unknown_tools_fail_closed(
    rule: PolicyRule,
    request_obj: ToolCallRequest,
) -> None:
    policy = Policy(rules=[rule])

    assert evaluate(policy, request_obj) == Decision(
        action="deny",
        rule_id=rule.id,
        reason=REASON_CONSTRAINT_VIOLATION,
    )


# ---------------------------------------------------------------------------
# Precedence, veto intersection, write escalation, and redaction
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("constrained_first", [True, False])
@pytest.mark.parametrize("constrained_action", ["allow", "needs_approval"])
def test_constraint_violation_never_falls_through_to_broader_allow(
    constrained_first: bool,
    constrained_action: str,
) -> None:
    constrained = PolicyRule(
        id="scoped",
        tool="read_file",
        action="allow" if constrained_action == "allow" else "needs_approval",
        allowed_paths=["./sandbox"],
    )
    broad = PolicyRule(id="wild-allow", tool="*", action="allow")
    rules = [constrained, broad] if constrained_first else [broad, constrained]
    policy = Policy(rules=rules)

    decision = evaluate(policy, _req("read_file", {"path": "/etc/passwd"}))

    assert decision == Decision(
        action="deny",
        rule_id="scoped",
        reason=REASON_CONSTRAINT_VIOLATION,
    )


def test_two_allow_rules_with_different_paths_intersect_under_veto_design() -> None:
    intersecting_policy = Policy(
        rules=[
            PolicyRule(id="allow-data", tool="read_file", action="allow", allowed_paths=["/data"]),
            PolicyRule(
                id="allow-scratch",
                tool="read_file",
                action="allow",
                allowed_paths=["/scratch"],
            ),
        ]
    )

    assert evaluate(intersecting_policy, _req("read_file", {"path": "/data/a.txt"})) == Decision(
        action="deny",
        rule_id="allow-scratch",
        reason=REASON_CONSTRAINT_VIOLATION,
    )
    assert evaluate(intersecting_policy, _req("read_file", {"path": "/scratch/b.txt"})) == Decision(
        action="deny",
        rule_id="allow-data",
        reason=REASON_CONSTRAINT_VIOLATION,
    )

    combined_policy = Policy(
        rules=[
            PolicyRule(
                id="allow-both",
                tool="read_file",
                action="allow",
                allowed_paths=["/data", "/scratch"],
            )
        ]
    )
    assert evaluate(combined_policy, _req("read_file", {"path": "/data/a.txt"})).action == "allow"
    assert (
        evaluate(combined_policy, _req("read_file", {"path": "/scratch/b.txt"})).action == "allow"
    )


def test_constrained_write_rule_escalates_on_pass_and_denies_on_violation() -> None:
    policy = Policy(
        require_approval_for_writes=True,
        rules=[
            PolicyRule(
                id="write-mail",
                tool="send_email",
                action="allow",
                is_write=True,
                allowed_recipients=["@example.com"],
            )
        ],
    )

    assert evaluate(policy, _req("send_email", {"to": "alice@example.com"})) == Decision(
        action="needs_approval",
        rule_id="write-mail",
        reason=REASON_WRITE_REQUIRES_APPROVAL,
    )
    assert evaluate(policy, _req("send_email", {"to": "evil@evil.com"})) == Decision(
        action="deny",
        rule_id="write-mail",
        reason=REASON_CONSTRAINT_VIOLATION,
    )


@pytest.mark.parametrize(
    ("rule", "arguments"),
    [
        (
            PolicyRule(id="r1", tool="read_file", action="allow", allowed_paths=["./sandbox"]),
            {"path": f"/etc/{SENTINEL_VALUE}"},
        ),
        (
            PolicyRule(id="r2", tool="http_get", action="allow", allowed_domains=["example.com"]),
            {"url": f"https://{SENTINEL_VALUE}.evil.com/"},
        ),
        (
            PolicyRule(
                id="r3", tool="send_email", action="allow", allowed_recipients=["@example.com"]
            ),
            {"to": f"{SENTINEL_VALUE}@evil.com"},
        ),
        (
            PolicyRule(id="r4", tool="http_get", action="allow", allowed_args={"method": ["GET"]}),
            {"method": SENTINEL_VALUE},
        ),
        (
            PolicyRule(id="r5", tool="send_email", action="allow", forbidden_args=["bcc"]),
            {"bcc": SENTINEL_VALUE},
        ),
    ],
)
def test_constraint_violation_reasons_never_leak_request_values(
    rule: PolicyRule,
    arguments: dict[str, object],
) -> None:
    policy = Policy(rules=[rule])

    decision = evaluate(policy, _req(rule.tool, arguments))

    assert decision.action == "deny"
    assert SENTINEL_VALUE not in decision.reason
