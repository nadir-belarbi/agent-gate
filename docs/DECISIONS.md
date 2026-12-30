# Engineering Decisions

This log captures non-obvious design decisions made while building `agent-gate`, so reviewers understand the trade-offs.

## 2026-12-27 — Day 1

### 1. `SPEC.md` as the single source of truth
- **Decision:** Generate `SPEC.md` at the repo root from the initial project brief and commit it first on `main`.
- **Why:** Keeps daily milestones small, auditable, and strictly scoped. Any future scope change updates `SPEC.md` and adds an entry here.

### 2. `src/` package layout pinned to Python 3.12
- **Decision:** Use `src/agent_gate/` with `requires-python = ">=3.12,<3.13"` and a local `.venv` running Python `3.12.10`.
- **Why:** Prevents accidental imports from the repo root during tests and ensures `pytest` exercises the installed package as consumers will use it.

### 3. FastAPI application factory (`create_app`) + frozen `Settings`
- **Decision:** Expose `create_app(settings: Settings | None = None) -> FastAPI` and load defaults from environment variables via a validated, frozen dataclass (`agent_gate.config.Settings`).
- **Why:** Makes unit testing isolated and deterministic without mutating global state, while still exporting `app = create_app()` for Uvicorn and Docker.

### 4. Zero-Key Demo Mode by default
- **Decision:** `AGENT_GATE_MODE` defaults to `"demo"` when unset; invalid modes or out-of-range ports raise `ValueError` immediately at startup.
- **Why:** Guarantees the service boots cleanly with no `.env` file or API keys while failing fast on misconfiguration.

### 5. Strict static analysis and coverage gate from Day 1
- **Decision:** Enable `mypy` (`strict = true`), `ruff` lint rules (`E, F, I, UP, B, S, SIM, RUF`, including Bandit-equivalent `S` checks), `ruff format --check`, `pip-audit`, and `pytest-cov` (`--cov-fail-under=85`) in CI.
- **Why:** Cheaper to keep clean from commit 1 than to retrofit security lints and strict typing later.

### 6. Non-root Docker image with read-only Compose filesystem
- **Decision:** Run the container as system user `appuser` with `read_only: true`, `tmpfs: ["/tmp"]`, and `no-new-privileges:true` in `docker-compose.yml`.
- **Why:** Applies least privilege by default for a security-focused project. (Day 5 will add a dedicated writable volume for SQLite.)

### 7. CI-only Docker verification on Day 1
- **Decision:** Docker CLI is not installed on the local Windows machine, so Docker verification (`docker compose config -q`, `docker build`, and a container `/health` smoke test) runs in a dedicated GitHub Actions job (`docker-smoke`).
- **Why:** Provides real container build/boot evidence without claiming unrun local tests. Both `README.md` and `docs/DAILY_LOG.md` state this split explicitly.

## 2026-12-28 — Day 2

### 8. Strict, frozen, forbid-extra Pydantic v2 policy models
- **Decision:** Configure `Policy`, `PolicyRule`, and `RateLimit` with `ConfigDict(extra="forbid", frozen=True, strict=True)`.
- **Why:** Rejects typos and unknown fields immediately (so a misspelled field cannot silently weaken a policy), prevents type coercion surprises such as `true` being accepted as `int`, and makes loaded policies immutable against accidental attribute reassignment.

### 9. Pin `default_action` to `Literal["deny"]` and separate empty files from empty-rule policies
- **Decision:** Restrict `Policy.default_action` to `Literal["deny"] = "deny"`, allow `{}` / `rules: []` to load as a deny-everything policy (`denies_all == True`), and reject truly empty files (0 bytes, whitespace, or comments only where `yaml.safe_load` returns `None`).
- **Why:** Makes it impossible to weaken the default fallback via config, while failing closed if a policy file is accidentally truncated or blank.

### 10. Leak-free `PolicyLoadError` messages with `from None`
- **Decision:** Report only known schema field names, integer indices, `<key>` placeholders for dynamic/unknown keys, static validator messages, and generic I/O/YAML errors. Suppress exception chaining with `raise ... from None`.
- **Why:** Pydantic's default `ValidationError` embeds `input_value`, and PyYAML's `YAMLError` can quote source lines. Stripping both prevents accidental policy contents or secrets from appearing in logs or HTTP responses.

### 11. Size-capped regular-file loading with `yaml.safe_load`
- **Decision:** Enforce `MAX_POLICY_BYTES = 64 * 1024` (64 KiB) using `os.fstat` on the open file descriptor plus a bounded `handle.read(max_bytes + 1)` read, and parse YAML exclusively with `yaml.safe_load`.
- **Why:** Avoids loading huge files or non-regular paths (directories/devices) into memory and blocks arbitrary Python object constructors.
- **Known limits:** PyYAML's `yaml.safe_load` still silently overwrites duplicate keys in the same mapping and expands YAML anchors/aliases (partially bounded by the 64 KiB cap). Tracked honestly for future hardening.

## 2026-12-29 — Day 3

### 12. Pure, deterministic, fail-closed rule evaluator with strict precedence
- **Decision:** Implement `evaluate(policy: Policy, request: ToolCallRequest) -> Decision` in `src/agent_gate/policy/evaluator.py` with no I/O, no global state, and no mutation of inputs. Precedence is strictly `deny > needs_approval > allow` regardless of rule order; ties among rules with the same highest-precedence effective action select the first matching rule in `policy.rules`.
- **Why:** Prevents accidental rule-order bugs from allowing a call that another matching rule denies or gates for approval, while keeping tie-breaking deterministic.

### 13. Unenforced rule constraints fail closed to `deny`
- **Decision:** When a matching rule whose action is `allow` or `needs_approval` defines any constraint not yet enforced (`allowed_args`, `forbidden_args`, `allowed_paths`, `allowed_domains`, `allowed_recipients`, `sensitivity_labels`, or `rate_limit`), `evaluate()` returns `deny` with `rule_id=rule.id` and static reason `REASON_UNENFORCED_CONSTRAINT`. Explicit `deny` rules keep `REASON_MATCHED_DENY`.
- **Why:** Silently ignoring constraints would turn scoped rules (such as `policies/example.yaml`) into blanket allows. Failing closed preserves security until Days 4 and 11 enforce each constraint.

### 14. Write approval escalation (`is_write` + `require_approval_for_writes`)
- **Decision:** When `policy.require_approval_for_writes` is `True` and a matching unconstrained rule has `is_write=True` and `action="allow"`, its effective action escalates to `needs_approval`. Explicit `deny` remains `deny`.
- **Why:** Enforces the policy-level "write actions require approval" invariant consistently during evaluation rather than relying only on YAML authors.

### 15. Exact tool matching and concrete request tool names
- **Decision:** Match rules strictly by `rule.tool == request.tool or rule.tool == "*"` with no case folding, trimming, or partial matching. `ToolCallRequest.tool` rejects `"*"` and whitespace via `_CONCRETE_TOOL_RE`.
- **Why:** Eliminates ambiguity between wildcards and real tool calls and prevents case/whitespace tricks from bypassing or accidentally matching rules.

### 16. Fail-closed runtime guard and leak-free `validate_request()`
- **Decision:** `evaluate()` checks `isinstance(policy, Policy)` and `isinstance(request, ToolCallRequest)` and wraps `_evaluate_validated()` in a catch-all returning `Decision(action="deny", rule_id=None, reason=...)` with static messages. `validate_request()` formats Pydantic errors using only known field names and `<key>` placeholders with `raise ... from None`.
- **Why:** Invalid runtime inputs, unexpected internal bugs, or malformed requests can never result in `allow` or leak sensitive argument values in reasons, errors, or tracebacks.

## 2026-12-30 — Day 4 (Pre-work)

### 17. Reject duplicate YAML keys, anchors, and aliases in the policy loader
- **Decision:** Replace `yaml.safe_load` with a `_StrictSafeLoader(yaml.SafeLoader)` subclass that rejects any YAML anchor or alias in `compose_node()` and any duplicate mapping key in `construct_mapping()` (without calling `flatten_mapping()`).
- **Why:** Once constraint enforcement lands on Day 4, a duplicate key silently overwriting a constraint (such as `allowed_paths` or `action`) is a direct security bug, and anchors/aliases add expansion and obfuscation risks. Resolves the known limit documented in Decision 11.

## 2026-12-30 — Day 4

### 18. Pure lexical constraint matchers with zero filesystem access (`matchers.py`)
- **Decision:** Implement path, domain/URL, recipient, and argument matchers in `src/agent_gate/policy/matchers.py` with zero filesystem or network I/O. Paths must already be canonical (no normalization-and-accept, no leading `//`, no `:` colons, no segments ending in `.` or space, no `..`, no backslashes, no `%`, no control characters). URLs reject backslashes, whitespace, control characters, and non-ASCII before `urllib.parse.urlsplit`; `url`/`urls` require `http` or `https`, while `domain`/`host` accept bare ASCII DNS hostnames only. `*.example.com` matches subdomains only (never `example.com` itself). Recipients require a single strict ASCII `local@domain` address.
- **Why:** Guarantees identical deterministic behavior on Windows and Linux without touching the host filesystem or DNS.
- **Known limits:** Because the evaluator never inspects the filesystem, it cannot detect symlinks inside an allowed directory pointing outside the allow-listed root. Tool implementations must enforce symlink/OS-level checks at execution time (tracked for `docs/LIMITATIONS.md`).

### 19. Explicit per-tool argument schemas and fail-closed unknown keys
- **Decision:** Define `TOOL_ARG_SCHEMAS` for `read_file`, `http_get`, and `send_email`. On any rule with `allowed_paths`, `allowed_domains`, or `allowed_recipients`, any argument key not explicitly known for that tool (or declared in `rule.allowed_args`) fails closed to `deny`. Wildcard (`"*"`) or unknown tools carrying resource constraints also fail closed to `deny`. `forbidden_args` compares keys after `.strip().casefold()`.
- **Why:** Prevents parameter smuggling (e.g., passing an unexpected key like `reply_to` or `BCC` / `" bcc "`) from bypassing resource or argument checks.

### 20. Veto semantics on constraint violations (intersection of multiple `allow` rules)
- **Decision:** When a matching `allow` or `needs_approval` rule fails a constraint (missing, wrong type, unparseable, or disallowed value), it yields an effective `deny` (`REASON_CONSTRAINT_VIOLATION`) rather than being skipped. Under strict `deny > needs_approval > allow` precedence, this prevents any constraint violation from falling through to a broader `allow` rule (such as `tool: "*"`).
- **Trade-off:** Two separate constrained `allow` rules for the same tool intersect rather than union (for example, one rule with `allowed_paths: ["/data"]` and another with `allowed_paths: ["/scratch"]` will deny both `/data/a.txt` and `/scratch/b.txt`). Policy authors should place multiple allowed roots in a single rule's `allowed_paths` list.

### 21. Reject `deny` rules with constraints in the schema/loader
- **Decision:** `PolicyRule` rejects any rule with `action: "deny"` that also sets `allowed_args`, `forbidden_args`, `allowed_paths`, `allowed_domains`, `allowed_recipients`, `sensitivity_labels`, or `rate_limit`.
- **Why:** Because a `deny` rule must never become easier to bypass when constraints are added, constraints on a `deny` rule would either be silently ignored (misleading policy authors) or weaken the deny. Rejecting them at load time eliminates the ambiguity.
