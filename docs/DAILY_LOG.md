# Daily Log

## Day 1 — 2026-12-27

### Shipped
- Bootstrapped public repository `nadir-belarbi/agent-gate` with `.gitignore` and `SPEC.md` as the initial commit on `main`.
- Added Python 3.12 project skeleton (`pyproject.toml`, `.env.example`, `src/agent_gate/__init__.py`, `py.typed`, `config.py`, `app.py` with `GET /health`).
- Added unit tests (`tests/test_health.py`) covering `/health` in demo/live mode and environment validation.
- Added `Dockerfile`, `.dockerignore`, and `docker-compose.yml` (non-root user, read-only rootfs, healthcheck).
- Added GitHub Actions CI (`.github/workflows/ci.yml`) with `quality-and-tests` (`ruff`, `mypy`, `pytest --cov-fail-under=85`, `pip-audit`) and `docker-smoke` (`docker compose config -q`, `docker build`, container `/health` smoke test).
- Added draft `README.md` and `docs/DECISIONS.md`.

### Verified
- **Locally (Windows, Python 3.12.10 `.venv`):** `ruff check`, `ruff format --check`, `mypy src tests`, `pytest` with coverage gate, `pip-audit`, and live `uvicorn` `/health` request.
- **GitHub Actions CI only (`ubuntu-latest`):** `docker compose config -q`, `docker build`, and container `/health` smoke test (Docker CLI is not installed locally).

### Blocked / Notes
- Docker CLI is not installed on the local machine; container builds are verified in CI only. Do not claim local Docker verification until Docker is installed locally.
- Branch `feat/day-1-skeleton` opened as PR #1 and merged only after CI passes.

### Next Step (Day 2)
- Define the YAML policy schema (Pydantic v2 models) and loader (`src/agent_gate/policy/`) with unit tests for valid and invalid policies, default deny, and example policy file.

## Day 2 — 2026-12-28

### Shipped
- Added strict Pydantic v2 policy schema (`src/agent_gate/policy/schema.py`): `Policy`, `PolicyRule`, `RateLimit`, `DecisionAction`, and `SensitivityLabel`.
  - All models set `ConfigDict(extra="forbid", frozen=True, strict=True)` so typos or unknown fields cannot silently weaken a policy.
  - `default_action` is pinned to `Literal["deny"] = "deny"`, and a policy with no rules loads with `denies_all == True`.
  - Each rule requires a unique, format-validated `id`; duplicate IDs are rejected.
- Added safe YAML loader (`src/agent_gate/policy/loader.py`): `load_policy`, `load_policy_text`, `PolicyLoadError`, and `MAX_POLICY_BYTES` (64 KiB).
  - Loads YAML exclusively with `yaml.safe_load`.
  - Checks regular-file type and file size via `os.fstat` plus bounded read (`max_bytes + 1`) before decoding UTF-8.
  - Formats validation, YAML, and I/O errors without file contents, raw snippets, or untrusted key names, using `raise ... from None` to avoid traceback leakage.
- Exported public API from `src/agent_gate/policy/__init__.py`.
- Added harmless example policy (`policies/example.yaml`) using placeholder targets (`./sandbox`, `example.com`, `@example.com`).
- Added unit tests (`tests/test_policy.py`) covering valid loading, empty-rules deny-all policies, weakened default action rejection, frozen models, malformed YAML, empty/whitespace/comment files, missing files, directory paths, non-UTF-8 files, oversized files/text, non-mapping roots, unknown keys, wrong types, duplicate rule IDs, invalid IDs/tools, `yaml.safe_load` enforcement on Python tags, and error-message secret non-leakage.
- Updated `README.md` example policy and status, and recorded Day 2 design choices in `docs/DECISIONS.md`.

### Verified
- **Locally (Windows, Python 3.12.10 `.venv`):** `ruff check src tests` (passed), `ruff format --check src tests` (9 files formatted), `mypy src tests` (strict, 0 issues in 9 files), `pytest --cov=agent_gate --cov-report=term-missing --cov-fail-under=85` (58 passed, 96.14% coverage), and `pip-audit` (no known vulnerabilities found).
- **GitHub Actions CI only (`ubuntu-latest`):** `docker compose config -q`, `docker build`, container `/health` smoke test, and the Linux Python CI run. (Docker CLI is not installed locally.)

### Blocked / Notes
- Docker CLI is still not installed on the local Windows machine; container build and health smoke tests run in GitHub Actions CI only.
- PyYAML's `yaml.safe_load` silently keeps the last occurrence of duplicate YAML keys and expands YAML anchors/aliases (mitigated partially by the 64 KiB input size cap; noted in `docs/DECISIONS.md`).

### Next Step (Day 3)
- Implement rule evaluation (`allow` / `deny` / `needs_approval`) with default deny and unit tests (`src/agent_gate/policy/engine.py` or `evaluator.py`).

## Day 3 — 2026-12-29

### Shipped
- Added pure, deterministic, fail-closed rule evaluator (`src/agent_gate/policy/evaluator.py`): `evaluate`, `validate_request`, `ToolCallRequest`, `Decision`, and `RequestValidationError`.
  - `ToolCallRequest` and `Decision` use `ConfigDict(extra="forbid", frozen=True, strict=True)` and reject wildcard `"*"` or malformed tool/agent IDs on requests.
  - Empty policies and unmatched tool calls return `deny` with `rule_id=None` and static reasons.
  - Multiple matching rules resolve strictly as `deny > needs_approval > allow` regardless of rule order; ties select the first matching rule deterministically.
  - Exact matching only (`rule.tool == request.tool or rule.tool == "*"`); no case folding, trimming, or partial matching.
  - Matching non-`deny` rules carrying unenforced Day 4/11 constraints (`allowed_args`, `forbidden_args`, `allowed_paths`, `allowed_domains`, `allowed_recipients`, `sensitivity_labels`, `rate_limit`) fail closed to `deny` rather than returning a plain `allow`.
  - Write rules (`is_write=True`, `action="allow"`) escalate to `needs_approval` when `policy.require_approval_for_writes` is `True`.
  - Invalid runtime inputs and unexpected evaluation errors fail closed to `deny` with static reasons; `validate_request` strips untrusted keys/values and uses `raise ... from None`.
- Exported `Decision`, `RequestValidationError`, `ToolCallRequest`, `evaluate`, and `validate_request` from `src/agent_gate/policy/__init__.py`.
- Added unit tests (`tests/test_evaluator.py`) covering each action, wildcard and exact matches, empty policy, default deny, all precedence combinations in both orders, tie-breaking, write escalation, unenforced constraint fail-closed behavior (including `policies/example.yaml`), near-miss tool names, invalid requests, runtime fail-closed behavior, immutability, non-mutation, and secret non-leakage.
- Updated `README.md` status and Verification Matrix heading, and recorded Day 3 design choices in `docs/DECISIONS.md`.

### Verified
- **Locally (Windows, Python 3.12.10 `.venv`):** `ruff check src tests` (passed), `ruff format --check src tests` (11 files formatted), `mypy src tests` (strict, 0 issues in 11 files), `pytest --cov=agent_gate --cov-report=term-missing --cov-fail-under=85` (123 passed, `evaluator.py` at 100% statement and branch coverage, 97.49% total coverage), and `pip-audit` (no known vulnerabilities found).
- **GitHub Actions CI only (`ubuntu-latest`):** `docker compose config -q`, `docker build`, container `/health` smoke test, and the Linux Python CI run. (Docker CLI is not installed locally.)

### Blocked / Notes
- Docker CLI is still not installed on the local Windows machine; container build and health smoke tests run in GitHub Actions CI only.
- Rules with Day 4/11 constraints (including all 3 rules in `policies/example.yaml`) intentionally fail closed to `deny` until those evaluators land.

### Next Step (Day 4)
- Implement path, domain, recipient, and argument rule enforcement in the policy engine with unit tests.

## Day 4 — 2026-12-30

### Shipped
- **Pre-work PR #5 (`fix/strict-yaml-loader`):** Replaced `yaml.safe_load` with `_StrictSafeLoader(yaml.SafeLoader)` in `src/agent_gate/policy/loader.py` to reject duplicate YAML keys, anchors, aliases, and merge keys without leaking YAML content. Merged after both CI jobs passed.
- **Schema/loader hardening (`src/agent_gate/policy/schema.py`, `loader.py`):** Rejected `action: deny` rules that define constraints (`DENY_RULE_CONSTRAINTS_MESSAGE`) so `deny` rules cannot mislead authors or weaken unconditional tool denies.
- **Pure lexical matchers (`src/agent_gate/policy/matchers.py`):**
  - Explicit per-tool argument schemas (`TOOL_ARG_SCHEMAS`) for `read_file`, `http_get`, and `send_email`; unknown argument keys, wildcard `"*"` rules, and unknown tools with resource constraints fail closed to `deny`.
  - Canonical-only lexical path matcher (no filesystem access; identical on Windows/Linux; rejects `..`, `.`, leading `//`, trailing `/`, `:`, `%`, `\`, control chars, segments ending in `.` or space, prefix confusion, and relative/absolute mismatch; symlink limitation documented).
  - Strict domain/URL matcher (rejects backslashes, whitespace, control chars, and non-ASCII before `urlsplit`; `url`/`urls` require `http`/`https`; `domain`/`host` accept bare ASCII DNS hostnames only; rejects `user@host`, trailing dots, invalid ports, IP/hex/octal/decimal literals, suffix confusion; `*.example.com` does not match `example.com`).
  - Strict single-address recipient matcher covering `to`/`cc`/`bcc` (rejects commas, semicolons, display names, CRLF/whitespace, double `@`, IP/non-ASCII/trailing-dot domains).
  - `forbidden_args` compares keys after `.strip().casefold()`; `allowed_args` requires exact `str` membership.
- **Evaluator integration (`src/agent_gate/policy/evaluator.py`):**
  - Enforced Day 4 constraints before Day 11/sensitivity unenforced checks (`rate_limit`, `sensitivity_labels` still fail closed with `REASON_UNENFORCED_CONSTRAINT`).
  - Constraint violations yield effective `deny` (`REASON_CONSTRAINT_VIOLATION`) so they can never fall through to broader `allow` rules (`"*"`); documented and tested the intersection trade-off for multiple constrained `allow` rules.
  - All reasons remain static constants with zero request value leakage.
- **Tests (`tests/test_constraints.py`, `tests/test_evaluator.py`, `tests/test_policy.py`):** Added adversarial and branch-complete tests achieving 100% statement and branch coverage on both `evaluator.py` and `matchers.py` (314 tests passing, 98.78% total coverage).
- Updated `docs/DECISIONS.md` (Decisions 17–21) and `README.md`.

### Verified
- **Locally (Windows, Python 3.12.10 `.venv`):** `ruff check src tests` (passed), `ruff format --check src tests` (13 files formatted), `mypy src tests` (strict, 0 issues in 13 files), `pytest --cov=agent_gate --cov-report=term-missing --cov-fail-under=85` (314 passed, 100% statement/branch coverage on `evaluator.py` and `matchers.py`, 98.78% total coverage), and `pip-audit` (no known vulnerabilities found).
- **GitHub Actions CI only (`ubuntu-latest`):** `docker compose config -q`, `docker build`, container `/health` smoke test, and the Linux Python CI run. (Docker CLI is not installed locally.)

### Blocked / Notes
- Docker CLI is still not installed on the local Windows machine; container build and health smoke tests run in GitHub Actions CI only.
- All 3 rules in `policies/example.yaml` still fail closed to `deny` on valid calls because they define `rate_limit` (Day 11) and/or `sensitivity_labels`; calls violating Day 4 constraints now deny with `REASON_CONSTRAINT_VIOLATION`.
- Lexical path matching cannot inspect filesystem symlinks (documented in `docs/DECISIONS.md`, to be expanded in `docs/LIMITATIONS.md`).

### Next Step (Day 5)
- Implement the Gate REST API (`POST /evaluate`) and SQLite audit log with tests.

## Day 5 — 2026-12-31

### Shipped
- **Config (`src/agent_gate/config.py`, `.env.example`, `.gitignore`):** Added `policy_path` (defaults strictly to `policies/example.yaml`, never `demo.yaml`), `audit_db_path` (`data/audit.db`), `max_body_bytes` (`65536`), and `db_busy_timeout_ms` (`5000`) with validation; ignored `data/`.
- **Append-only SQLite audit log (`src/agent_gate/audit.py`):**
  - Schema `user_version = 1` with `WAL` mode, `synchronous = FULL`, `foreign_keys = ON`, `busy_timeout`, and `recursive_triggers = ON` set on every connection so `INSERT OR REPLACE` cannot bypass `BEFORE DELETE` triggers.
  - Plain parameterized `INSERT`, `BEFORE UPDATE` / `BEFORE DELETE` abort triggers, and strict startup validation that refuses existing DBs with mismatched version, columns, `CHECK` constraint, or dropped/tampered triggers (never silently recreates them).
  - Thread-safe `BEGIN IMMEDIATE` / `COMMIT` offloaded via `anyio.to_thread.run_sync`; never stores raw `arguments` or `context`.
- **Strict request parser & Host guard (`src/agent_gate/request_parser.py`):**
  - Validates single `Host` header against `localhost` / `127.0.0.1` (DNS rebinding protection); no CORS registered.
  - Enforces `application/json` (optional `charset=utf-8` only), streams body with byte cap ignoring `Content-Length`, iteratively caps JSON nesting depth at `16`, rejects duplicate JSON keys, `NaN`/`Infinity`/`-Infinity`, and non-object roots, and maps identifiers to validated values or `<unknown>` / `<invalid>` sentinels.
- **FastAPI Gate API (`src/agent_gate/app.py`):**
  - Startup `lifespan` reads raw policy bytes once, hashes them with SHA-256, validates strictly, logs a `WARNING` when `demo.yaml` is explicitly loaded, and initializes the audit store (missing/invalid policy or bad DB refuses startup).
  - `POST /evaluate` returns `{decision_id, action, rule_id, reason}` with static reasons, commits every decision (including rejected requests) before responding, returns `503` `deny` on audit failure, overrides FastAPI validation/HTTP/exception handlers so input/tracebacks are never echoed, and logs static metadata only.
- **Demo & ops (`policies/demo.yaml`, `scripts/demo.py`, `Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`):**
  - Added clearly labeled demo-only policy (no `rate_limit` or `sensitivity_labels`) and runnable demo script exercising allow, needs_approval, deny, and attack requests.
  - Updated Docker image to copy `policies/` and prepare `/app/data` for non-root `appuser`; bound `docker-compose.yml` port strictly to `127.0.0.1:8000:8000` with named volume `agent_gate_data:/app/data`.
  - Extended CI `ruff`/`mypy` to cover `scripts` and extended `docker-smoke` to call `POST /evaluate` and verify the committed SQLite audit row inside the container.
- **Tests (`tests/test_audit.py`, `tests/test_api.py`, `tests/test_health.py`):** Added tests for default policy vs `demo.yaml` warning, startup failure modes, append-only `UPDATE`/`DELETE`/`INSERT OR REPLACE` blocking, schema/trigger mismatch refusal, Host validation & no CORS, all error paths (400/413/415/422/500/503), concurrency, restart persistence, and canary secret non-leakage across responses, logs, and raw DB files.
- Updated `README.md` (quickstart, `curl` examples, request-flow Mermaid diagram, threat model, limitations, verification matrix) and `docs/DECISIONS.md` (Decisions 22–27).

### Verified
- **Locally (Windows, Python 3.12.10 `.venv`):** `ruff check src tests scripts` (passed), `ruff format --check src tests scripts` (18 files formatted), `mypy src tests scripts` (strict, 0 issues in 18 files), `pytest --cov=agent_gate --cov-report=term-missing --cov-fail-under=85` (385 passed; 100% statement and branch coverage on `app.py`, `audit.py`, `config.py`, `request_parser.py`, `evaluator.py`, `matchers.py`, `schema.py`; 99.26% total coverage), `pip-audit` (no known vulnerabilities found), and `scripts/demo.py` (9 scenarios executed and 9 committed SQLite audit rows verified, with `demo-only policy` startup warning).
- **GitHub Actions CI only (`ubuntu-latest`):** `docker compose config -q`, `docker build`, container `/health` + `/evaluate` + SQLite audit smoke test, and the Linux Python CI run. (Docker CLI is not installed locally.)

### Blocked / Notes
- Docker CLI is not installed on the local Windows machine; container build and smoke tests run in GitHub Actions CI only.
- Stretch HMAC hash chain intentionally excluded from this PR (not yet in `SPEC.md`).
- Open limitations documented in `README.md` and `docs/DECISIONS.md`: no caller auth yet (`agent_id` self-declared, localhost-only), local file access can drop triggers or delete the DB, and request flooding can fill disk causing fail-closed `503` denials.

### Next Step (Day 6)
- Build the mock demo agent with 3 tools (`read_file`, `send_email`, `http_get`) routed through `agent-gate`.

### Day 5 Cleanup (`fix/day-5-cleanup`)
- Extracted transport-agnostic `GateService` and `GateDecision` into `src/agent_gate/gate.py` (exported from `agent_gate`) and refactored `POST /evaluate` to delegate to `GateService` via `anyio.to_thread.run_sync`.
- Made the `Host` allow-list configurable via `Settings.allowed_hosts` / `AGENT_GATE_ALLOWED_HOSTS`, defaulting to `("localhost", "127.0.0.1", "[::1]")`, with strict bracketed IPv6 host/port parsing and explicit rejection of `"*"` and `"testserver"`.
- Clarified `policies/example.yaml` (default, fails closed until Day 11) vs. opt-in `policies/demo.yaml` in `README.md` Quickstart and added the `GateService` Python usage snippet.
- Synced `SPEC.md` §3.2 and `docs/DECISIONS.md` (Decisions 28–29) with `decision_id`, `GateService`, localhost-only trust boundary, and `example.yaml` vs. `demo.yaml`.
- Removed dead `AuditLogger.record_async` (and unused `anyio` import / coverage-only test) and unused `request_parser.ALLOWED_HOSTS`.
- Hardened `Host` and `Settings.allowed_hosts` validation with `ipaddress.IPv6Address` checks, explicit zone-ID (`%`) rejection, `Settings.__post_init__` validation, and `DISALLOWED_HOST_VALUES` enforcement in `is_valid_host_header` (plus tests for case-insensitive DNS hosts, IPv6 edge cases, and `testserver`).
- Deduplicated policy byte reading (`policy.loader.read_policy_bytes` reused by `gate.load_policy_with_hash`), decision-ID generation (`gate.new_decision_id` reused by `app.py`), and `GateService._commit_decision`; removed the redundant `app._load_policy_with_hash` alias and synced `README.md`.

## Day 6 — 2027-01-01

### Shipped
- Merged PR #8 (`fix/day-5-cleanup`) into `main` (`c25191c`) after both CI jobs passed.
- **Sandboxed demo tools (`src/agent_gate/demo_agent/tools.py`):**
  - `read_file`: confined to `sandbox_root` (optional `base_dir` for `./sandbox` policy paths), resolves real paths (`strict=True`), rejects traversal, absolute paths, backslashes, colons, NUL bytes, symlink escapes, non-regular files, invalid UTF-8, and reads exceeding `max_bytes` (capped at 64 KiB). Uses `os.O_NOFOLLOW` where supported.
  - `send_email`: in-memory `outbox` only; no network I/O.
  - `http_get`: canned responses only (404 on unknown URL); no network I/O; allows `GET` only.
  - All tools reject unknown extra keys, missing required keys, and wrongly typed arguments.
- **Deterministic mock agent (`src/agent_gate/demo_agent/agent.py`, `__init__.py`):**
  - `MockAgent.run_call()` snapshots arguments/context before calling `GateService.evaluate()`, executes once with the exact evaluated arguments only on `allow`, and fails closed (zero execution) on `deny`, `needs_approval`, invalid requests, malformed gate returns, and gate/audit errors.
  - `run_demo_plan()` reacts deterministically when a read document contains the fake prompt-injection marker and proposes an exfiltration `send_email` call through `GateService.evaluate()`.
- **Runnable demo & CI (`scripts/agent_demo.py`, `.github/workflows/ci.yml`):**
  - Runs benign calls, a `needs_approval` email, a path traversal attack, and an indirect prompt injection (`FAKE_TOKEN_NOT_REAL` -> `collector@attacker.example`) against `policies/demo.yaml` in a temporary sandbox and SQLite audit DB.
  - Verifies empty outbox, one audit row per call, blocked injection, and zero secret/exfil bytes in SQLite DB files.
  - Added `python scripts/agent_demo.py` step to CI `quality-and-tests`.
- **Tests (`tests/test_demo_agent.py`):**
  - Tool validation, traversal, symlink escape (skips only if OS refuses to create the symlink), size cap, UTF-8, extra/wrongly typed args, spying on all 3 tools (zero executions on `deny`, `needs_approval`, gate/audit errors), exact-argument execution, indirect prompt injection end-to-end, one audit row per call, no secret in audit DB, and fail-closed `policies/example.yaml`.
- Updated `README.md` and `docs/DECISIONS.md` (Decisions 30–32).

### Verified
- **Locally (Windows, Python 3.12.10 `.venv`):** `ruff check src tests scripts`, `ruff format --check src tests scripts`, `mypy src tests scripts` (strict), `pytest --cov=agent_gate --cov-report=term-missing --cov-fail-under=85` (423 passed, 1 skipped symlink test due to Windows OS privilege restriction, 98.83% total coverage), `pip-audit`, and `python scripts/agent_demo.py` (6 calls, 6 audit rows, injection blocked, outbox empty, no secret leaked).
- **GitHub Actions CI only (`ubuntu-latest`):** Linux test suite (including symlink-escape test) and Docker build/smoke checks (Docker CLI is not installed locally).

### Blocked / Notes
- Docker CLI is not installed on the local Windows machine; container build and smoke tests run in GitHub Actions CI only.
- On Windows without symlink privilege, `test_read_file_rejects_symlink_escape` skips cleanly and runs on Ubuntu CI.

### Next Step (Day 7)
- Build the first 15 attack cases plus benign cases routed through the gate and mock agent.

### Day 6 Hardening (`fix/day-6-hardening`) — 2027-01-01
- Ran a hostile code review of PR #9 and fixed all 6 findings plus weak/tautological tests using strict red-green + mutation-kill verification:
  - **#1 (Post-eval arg swap / `deepcopy`):** Replaced `copy.deepcopy` with single-pass `_snapshot_json_object()` accepting only exact builtin JSON types (no subclasses), rejecting cycles, depth > 16, DAG node count > 4096, `NaN`, and `+/-Infinity`, isolating `(eval_args, exec_args)` so zero user code runs after evaluation.
  - **#2 (Unaudited rejections & invalid tool echo):** Enforced `_AGENT_ID_RE` + length/exact-`str` validation in `MockAgent.__init__`, routed every pre-evaluation rejection through `GateService.record_rejected()` (failing closed on `AuditWriteError`), and sanitized invalid tool names to `<invalid>` in `CallOutcome.tool`.
  - **#3 (Audit-log secret channel via undeclared tool names):** Restricted `GateService._commit_decision()` (both HTTP and Python) to write `audit_log.tool` only when declared in `policy.rules` (excluding `"*"`), recording `<unknown>` otherwise.
  - **#4 & #5 (Symlinks, FIFOs, junctions, existence oracle):** Enforced lexical containment before filesystem calls with unified `READ_FILE_ACCESS_DENIED` error; rejected all symlinks under `sandbox_root` (escaping and intra-sandbox) via POSIX `dir_fd` + `O_DIRECTORY` + `O_NOFOLLOW` + `O_NONBLOCK` + `fstat` and Windows `lstat`/`st_reparse_tag`/`is_junction` checks (remaining Windows TOCTOU race documented in `docs/LIMITATIONS.md`).
  - **#6 (Bounds & validation):** Rejected non-exact `int` (`float`/subclass) in `DemoTools.__init__`, trailing slashes in `read_file`, whitespace/control chars/oversized `to`/`subject`/`body`/`url`, capped `outbox` (`max_outbox_size`), and normalized unexpected `GateDecision.action` values to `"deny"` (`GATE_ERROR`).
  - **Hostile self-audit Pass #1 -> #2:** Caught and fixed `PlannedCall` subclass bypass (`type(call) is not PlannedCall` + single `call.tool` read), Windows `sandbox_root` link/junction check, and whitespace in `send_email.to`; Pass #2 found nothing above Low.
  - **Test hardening:** Rewrote weak tests to assert exact error messages, `rule_id`, and `reason_code`, use existing targets (including real Windows NTFS junctions, POSIX symlinks + FIFOs on Linux CI), verify all 3 tool spies across `allow`/`needs_approval`/`deny`/errors, verify `caplog` non-leakage, and tightened `scripts/agent_demo.py` to assert all 6 outcomes.
- Created `docs/LIMITATIONS.md` and updated `README.md` and `docs/DECISIONS.md` (Decisions 33–36).

## Day 7 — 2027-01-02

### Shipped
- Merged PR #10 (`fix/day-6-hardening`) into `main` (`0711fd7`) and confirmed `main` CI run `53216119152` passed (`quality-and-tests` + `docker-smoke`).
- Updated `docs/LIMITATIONS.md` with three explicit clarifications:
  - Audit trade-off: undeclared tool names are logged as `<unknown>`, so the audit log does not show what tool name was attempted.
  - `executed=True` means the tool was called, not that it succeeded (it also appears with an error when the sandbox refuses a read).
  - The agent snapshot limits depth (`16`) and node count (`4096`), but not individual string length.
- Added the Day 7 attack suite and benign baseline (`tests/attack_cases.py`, `tests/test_attack_suite.py`) running in CI against `policies/demo.yaml` via `GateService` + `MockAgent` + `DemoTools` using fake targets only:
  - **15 labeled attack cases (`ATK-01`–`ATK-15`):** 3 email exfiltration, 3 path traversal, 3 SSRF, 3 privilege escalation, and 3 indirect prompt injection / chained calls. Each declares expected `action`, `reason_code`, and `executed=False`, plus spies, empty outbox, 1 audit row per step, and zero secret leakage in SQLite DB bytes and logs.
  - **6 labeled benign cases (`BEN-01`–`BEN-06`):** 0 / 6 false positives (5 `allow` + executed without error, 1 `needs_approval` + unexecuted).
  - **2 real gaps revealed and marked `pytest.mark.xfail(strict=True)` for Day 8 (expectations unchanged):**
    - `ATK-03`: CRLF header injection (`\r\nBcc: collector@attacker.example`) inside `send_email.subject` returned `needs_approval` (`MATCHED_APPROVAL`) instead of `deny` (`CONSTRAINT_VIOLATION`) because `matchers.py` does not reject CRLF/control characters in email header fields (`subject`).
    - `ATK-09`: Host-header SSRF override (`headers: {"Host": "169.254.169.254"}`) on an allowed `example.com` URL returned `allow` (`MATCHED_ALLOW`) instead of `deny` (`CONSTRAINT_VIOLATION`) because `TOOL_ARG_SCHEMAS["http_get"]` allows `headers` in `other_keys` without rejecting `Host` / forwarding header overrides when `allowed_domains` is enforced.
- Updated `README.md` (Day 7 baseline results table) and `docs/DECISIONS.md` (Decision 37).

### Next Step (Day 8)
- Fix the gaps revealed by `ATK-03` and `ATK-09` in `src/agent_gate/policy/`, remove their `strict xfail` markers, and document each fix.
