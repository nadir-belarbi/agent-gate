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
