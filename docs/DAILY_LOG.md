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
