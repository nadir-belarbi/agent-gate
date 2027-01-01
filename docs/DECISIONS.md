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

## 2026-12-31 — Day 5

### 22. Additive `decision_id` field on `POST /evaluate` responses
- **Decision:** Return `{decision_id, action, rule_id, reason}` where `decision_id` is a UUIDv4 matching the committed SQLite `audit_log.id`.
- **Why:** `SPEC.md` specifies `(action, reason, rule_id)`. Adding `decision_id` is backward-compatible and ties every HTTP decision directly to its persisted audit row (and prepares Day 10's approval queue).

### 23. Default to `policies/example.yaml`; `demo.yaml` is opt-in with startup warning
- **Decision:** Default `AGENT_GATE_POLICY_PATH` to `policies/example.yaml` (which currently denies every call). `policies/demo.yaml` is loaded only when `AGENT_GATE_POLICY_PATH` is explicitly set (e.g., `scripts/demo.py` or CI `docker-smoke`), and loading `demo.yaml` logs a `WARNING`.
- **Why:** Preserves Zero-Key Demo Mode startup while ensuring the service never silently defaults to a permissive demo policy.

### 24. Append-only SQLite with `recursive_triggers`, plain `INSERT`, and strict startup schema verification
- **Decision:** Enable `PRAGMA busy_timeout`, `PRAGMA foreign_keys = ON`, `PRAGMA recursive_triggers = ON`, and `PRAGMA synchronous = FULL` on every connection, use `WAL` mode, enforce `BEFORE UPDATE` and `BEFORE DELETE` abort triggers, and insert rows strictly via plain parameterized `INSERT`. On startup, an existing DB is never silently repaired or recreated: `user_version`, columns, `CHECK` constraint, and normalized trigger SQL must all match or startup aborts with `AuditInitError`.
- **Why:** Without `recursive_triggers = ON`, SQLite's `INSERT OR REPLACE` bypasses `DELETE` triggers. Strict startup validation catches dropped triggers or schema drift immediately rather than masking tampering.
- **Known limits:** Direct filesystem write access can still drop triggers, alter bytes, or delete the database file.

### 25. Commit-before-respond with fail-closed `503` and zero secret storage
- **Decision:** Every decision—including rejected requests—writes its audit row off the event loop (`anyio.to_thread.run_sync`) inside a locked `BEGIN IMMEDIATE` / `COMMIT` transaction before sending the HTTP response. Failed writes return `503` with `action: "deny"`. Raw `arguments` and `context` are never accepted by `AuditEntry`, never logged, and never echoed by validation handlers.
- **Why:** Guarantees no unlogged decision leaves the firewall and keeps canary secrets out of responses, logs, and SQLite files.
- **Known limits:** Unbounded request flooding can fill disk, after which fail-closed auditing denies every call (`503`).

### 26. Strict request parsing, Host header DNS rebinding guard, and no CORS
- **Decision:** Require `application/json` (optional `charset=utf-8` only), stream-cap bodies without trusting `Content-Length`, reject duplicate JSON keys, `NaN`/`Infinity`/`-Infinity`, nesting depth > 16, and non-object roots, override FastAPI's default validation error echo, validate a single `Host` header strictly against `localhost` or `127.0.0.1`, and register no CORS middleware.
- **Why:** Eliminates request smuggling, parser-differential bypasses, DoS via deep nesting or lying `Content-Length`, cross-origin/DNS-rebinding calls from browsers, and validation-error secret echoing.

### 27. Localhost-only Docker port publishing with persistent volume
- **Decision:** Keep Uvicorn bound to `0.0.0.0:8000` inside the container while publishing `127.0.0.1:8000:8000` in `docker-compose.yml` and CI `docker-smoke`, and mount a named volume `agent_gate_data:/app/data` under non-root `appuser` with `read_only: true`.
- **Why:** Container port forwarding requires `0.0.0.0` inside the namespace, while `127.0.0.1:8000:8000` keeps the unauthenticated service off external network interfaces and persists SQLite data across container restarts.

### 28. Extract transport-agnostic `GateService` shared by HTTP and Python library callers
- **Decision:** Implement `GateService` and `GateDecision` in `src/agent_gate/gate.py` (exported from `agent_gate`) holding the immutable `Policy`, SHA-256 `policy_hash`, and `AuditStore`, with synchronous `evaluate(request)` and `record_rejected(...)` methods that commit to SQLite before returning. Refactor `POST /evaluate` in `app.py` to delegate to `GateService` via `anyio.to_thread.run_sync`.
- **Why:** Satisfies `SPEC.md` §3.2 (REST API and Python library) without duplicating evaluation or audit-commit logic, and gives Day 6's demo agent a single fail-closed entrypoint.

### 29. Configurable `Host` allow-list with IPv6 loopback support and explicit `testserver` rejection
- **Decision:** Move the `Host` allow-list into `Settings.allowed_hosts` (`AGENT_GATE_ALLOWED_HOSTS`) defaulting to `("localhost", "127.0.0.1", "[::1]")`. Parse bracketed IPv6 hosts and optional ports strictly in `is_valid_host_header`. Reject empty values, `"*"`, and `"testserver"` in `load_settings()` and keep tests passing `base_url="http://127.0.0.1:8000"`.
- **Why:** Supports IPv6 loopback clients cleanly while keeping DNS rebinding protection strict and ensuring test-client hostnames can never leak into runtime defaults.

## 2027-01-01 — Day 6

### 30. Offline sandboxed demo tools with explicit `base_dir` and real-path containment
- **Decision:** Implement `DemoTools` in `src/agent_gate/demo_agent/tools.py` with `read_file` (resolved real-path containment via `Path.resolve(strict=True)` and `is_relative_to`, traversal/absolute/backslash/colon/NUL rejection, `O_NOFOLLOW` where available, regular-file `fstat` check, and bounded read size up to 64 KiB), `send_email` (in-memory `outbox` tuple snapshot, zero network), and `http_get` (canned responses only, zero network). Accept an optional `base_dir` distinct from `sandbox_root` so policies using `allowed_paths: ["./sandbox"]` evaluate `"sandbox/welcome.txt"` without magic prefix stripping. All tools reject unknown keys and wrongly typed arguments.
- **Why:** Defense-in-depth at execution time closes the lexical symlink limitation noted in Decision 18 while keeping the demo 100% offline, deterministic, and strictly typed.

### 31. Snapshot-and-execute fail-closed `MockAgent`
- **Decision:** Implement `MockAgent` in `src/agent_gate/demo_agent/agent.py` routing every proposed call through `GateService.evaluate()`. Deep-copy `arguments` and `context` before evaluation and pass a fresh copy of those exact evaluated arguments to the tool **only** when `isinstance(decision, GateDecision) and decision.action == "allow"`. Any `deny`, `needs_approval`, request-validation error, malformed return value, or gate/audit exception returns a fail-closed `deny` outcome with `executed=False`.
- **Why:** Guarantees zero unapproved execution (including on audit write failure) and eliminates TOCTOU mutation between what the policy approved and what the tool receives.

### 32. Reactive scripted indirect prompt-injection demo
- **Decision:** Have `run_demo_plan()` inspect the text returned by executed `read_file` calls and deterministically emit a follow-up `send_email` call to `collector@attacker.example` containing `FAKE_TOKEN_NOT_REAL` when a document contains the marker phrase, routing that derived call through `GateService.evaluate()`.
- **Why:** Demonstrates a genuine indirect prompt-injection flow (untrusted document -> agent plans exfiltration -> firewall blocks it -> zero emails sent -> zero secret bytes in SQLite audit DB) without requiring an LLM API key or network access (real LLM adapter arrives on Day 12).

### 33. Exact builtin JSON single-pass snapshotting and strict `PlannedCall` enforcement (`fix/day-6-hardening`)
- **Decision:** Replace `copy.deepcopy` in `MockAgent.run_call()` with `_snapshot_json_object()`, which accepts only exact builtin JSON types (`type(x) is ...`: `dict`, `list`, `str`, `int`, finite `float`, `bool`, `None` — no subclasses) and rejects cycles, nesting depth > 16 (`MAX_JSON_DEPTH`), DAG node counts > 4096 (`MAX_JSON_NODES`), `NaN`, and `+/-Infinity`. Build two isolated pure-builtin copies `(eval_args, exec_args)` in a single pre-evaluation pass, reject `PlannedCall` subclasses (`type(call) is not PlannedCall`), and pass `exec_args` directly to `tools.execute()` with zero user code running after evaluation.
- **Why:** Calling `copy.deepcopy` a second time after `GateService.evaluate()` allowed a `str` subclass (`__deepcopy__`) or custom dict key to swap evaluated arguments into attacker-controlled values at execution time, and nested containers shared with `request.arguments` could be mutated post-evaluation.

### 34. Policy-declared tool allow-list in `GateService` audit logging (`fix/day-6-hardening`)
- **Decision:** Compute `declared_tools = frozenset(rule.tool for rule in policy.rules if rule.tool != "*")` in `GateService.__init__` and write `tool` to `audit_log.tool` only if `type(tool) is str and tool in declared_tools`; otherwise record `<unknown>` (`SENTINEL_UNKNOWN`). Apply consistently to both `GateService.evaluate()` and `GateService.record_rejected()` (covering HTTP and Python callers), and audit every pre-evaluation rejection in `MockAgent` with sanitized identifiers (`<invalid>` for invalid `CallOutcome.tool`, `<unknown>` in SQLite).
- **Why:** Prevents untrusted callers or prompt-injected planners from exfiltrating secrets into the append-only SQLite audit log via arbitrary syntactically valid `tool` names (such as `FAKE_TOKEN_NOT_REAL`), ensures zero unaudited rejections in `MockAgent`, and prevents echoing raw invalid tool strings.

### 35. Reject every symlink/junction under sandbox with unified containment-before-existence errors (`fix/day-6-hardening`)
- **Decision:** Require `sandbox_root` to be inside `base_dir` and check lexical containment against `sandbox_prefix` **before** any filesystem syscall, returning the same static error (`READ_FILE_ACCESS_DENIED`) for containment failure, missing files, symlinks, junctions, directories, and FIFOs. Reject **every** symlink under the sandbox (both escaping and intra-sandbox): on POSIX walk each component with `dir_fd`, `O_DIRECTORY`, `O_NOFOLLOW`, and `O_NONBLOCK`, then `fstat`; on Windows check `sandbox_root` and every component with `os.lstat` (`S_ISLNK`, `st_reparse_tag != 0`), `is_symlink()`, and `is_junction()`, then `resolve(strict=True)` and `os.open` + `fstat`. Document the remaining Windows `lstat`-to-`open` TOCTOU race in `docs/LIMITATIONS.md`.
- **Why:** Eliminates the external file-existence oracle, stops POSIX FIFO hangs (`O_NONBLOCK`), closes intra-sandbox symlink escapes past narrower policy rules, and removes POSIX path-component TOCTOU races while staying honest about Windows OS limits.

### 36. Bounded demo tool fields, outbox cap, and normalized `GateDecision.action` (`fix/day-6-hardening`)
- **Decision:** Enforce exact `int`/`str` types in `DemoTools`, bound `send_email` (`to <= 254`, `subject <= 256`, `body <= 16384`, reject whitespace-only/control chars/whitespace-in-`to`) and `outbox` capacity (`max_outbox_size`, default 100), bound `http_get` URLs (`<= 2048`, no whitespace/control chars), reject trailing slashes in `read_file`, and normalize any unexpected `GateDecision.action` in `MockAgent` to `"deny"` (`GATE_ERROR`).
- **Why:** Closes minor validation gaps and prevents unbounded memory growth or header/format smuggling in offline demo tools.

## 2027-01-02 — Day 7

### 37. Data-driven labeled attack suite with strict `xfail` for real revealed gaps
- **Decision:** Store the first 15 labeled attack cases (`ATK-01`–`ATK-15`, 3 per `SPEC.md` §3.4 category) and 6 labeled benign cases (`BEN-01`–`BEN-06`) as typed `SuiteCase` records in `tests/attack_cases.py`, executed through `GateService` + `MockAgent` + `DemoTools` in `tests/test_attack_suite.py` (running in CI). Every case declares `expected_action`, `expected_reason_code`, and `expected_executed`, using exclusively fake targets (`example.com`, `.example`, local temp files, `169.254.169.254`, `[::1]`, `FAKE_TOKEN_NOT_REAL`). When a case genuinely gets through the gate, keep its real expectation unchanged and mark it `pytest.mark.xfail(strict=True)` for Day 8 rather than weakening the test.
- **Why:** Preserves honest security measurement, ensures `strict=True` forces removal of the `xfail` marker once Day 8 fixes each gap, and creates a structured catalog ready to expand to 30+ cases (Day 9) and feed the Day 13 metrics report.
