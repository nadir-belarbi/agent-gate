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
