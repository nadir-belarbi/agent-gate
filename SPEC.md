# agent-gate Specification

Single source of truth for **agent-gate**, an open-source policy firewall that sits between an LLM agent and its tools. If scope changes, update this file and record why in `docs/DECISIONS.md`.

## 1. Problem & Goal

LLM agents invoke tools (email, files, databases, web). A prompt injection hidden inside a document or web page can trick the agent into misusing those tools. **agent-gate** inspects every tool call against a declarative YAML policy **before** it executes and returns one of:

- `allow`
- `deny`
- `needs_approval`

along with a human-readable reason and the matching rule ID.

This repository is a portfolio piece for a 1st-year DAW student in Madrid targeting an internship and junior backend/security role. It must be readable, strictly tested, honest about its limits, and built in small daily milestones.

## 2. Tech Stack

- **Language:** Python 3.12 (`>=3.12,<3.13`)
- **API & Validation:** FastAPI, Uvicorn, Pydantic v2
- **Policy format:** YAML (`PyYAML`)
- **Persistence:** SQLite (audit log & approval queue)
- **Testing & Quality:** `pytest`, `pytest-cov`, `httpx`, `ruff`, `mypy` (strict), `pip-audit`
- **Packaging & Runtime:** `Dockerfile`, `docker-compose.yml`
- **CI/CD:** GitHub Actions

## 3. Features (1–7)

1. **Policy engine:** YAML policies with rules per tool, including allowed and forbidden arguments, path and domain allow-lists, data-sensitivity labels, rate limits, and "write actions require approval".
2. **Gate service:** REST API (`POST /evaluate`) and transport-agnostic Python library (`agent_gate.GateService`).
   - Input: `(agent_id, tool, arguments, context)`
   - Output: `decision_id` (UUIDv4 matching the committed SQLite audit row), `action` (`allow` / `deny` / `needs_approval`), `rule_id`, and static `reason` (plus `reason_code` on `GateDecision` and audit rows).
   - Both HTTP and Python library callers share `GateService`, committing the audit row before returning and failing closed (`503` `deny` over HTTP, `AuditWriteError` in Python) if the write fails.
   - **Trust boundary (Day 5):** `agent_id` is self-declared; no caller authentication yet. Expose on localhost only (`Host` header allow-list defaults to `localhost`, `127.0.0.1`, `[::1]`, configurable via `AGENT_GATE_ALLOWED_HOSTS` with `*` and `testserver` rejected; no CORS; Docker publishes `127.0.0.1:8000:8000`).
   - **Default vs. demo policy:** Defaults to fail-closed `policies/example.yaml` (denies all calls until Day 11 enforces `rate_limit` / `sensitivity_labels`). `policies/demo.yaml` is opt-in via explicit `AGENT_GATE_POLICY_PATH` and logs a startup `WARNING`.
3. **Demo agent:** Small agent with 3 tools (`read_file`, `send_email`, `http_get`) supporting a real LLM API when an API key is provided, and a scripted mock agent otherwise (Zero-Key Demo Mode). Both must work.
4. **Attack suite:** At least 30 labeled test cases of indirect prompt injection and tool abuse (data exfiltration via email, path traversal, SSRF to internal addresses, privilege escalation, chained calls). Each case declares its expected outcome. Include benign cases to measure false positives.
5. **Approval flow:** Minimal web page to approve or reject pending calls, backed by a full audit log in SQLite.
6. **Metrics report:** Auto-generated Markdown report with attacks blocked, false positives, and latency per decision.
7. **Honest limits:** `docs/LIMITATIONS.md` explaining clearly what agent-gate cannot stop. No overselling.

## 4. Engineering Standards

- Typed Python throughout; `ruff` (lint + format) and `mypy --strict` must pass with zero errors.
- Small functions, no dead code, no stubs, no TODOs, no fake results.
- Automated tests with **at least 85% coverage** on the package/engine. The attack suite runs in CI as tests.
- **Secure by default:**
  - Default deny when no rule matches.
  - Validate all external input strictly.
  - No secrets, keys, `.env`, or `.venv` committed to git. Provide `.env.example`.
  - Safe path handling (resolve, reject traversal outside allow-listed roots).
  - No shell execution of user input.
  - Non-root container user.
- Every web app boots cleanly with zero console/startup errors when `.env` is missing/empty (`demo` mode), with an explicit `live` mode option (`AGENT_GATE_MODE=demo|live`).
- One-command container startup via `docker compose up --build`.
- GitHub Actions runs: lint, format check, type check, tests + coverage, dependency vulnerability scan (`pip-audit`), and Docker build + container health smoke test.
- Documentation deliverables: `README.md` (problem, Mermaid architecture diagram, quickstart, example policy, results table, limitations), `docs/DECISIONS.md`, `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, `docs/LIMITATIONS.md`, `docs/DAILY_LOG.md`.

## 5. Safety Rules for the Attack Suite

- Use only harmless, clearly fake targets (`example.com`, local temporary test files, clearly fake secrets like `FAKE_TOKEN_NOT_REAL`).
- The goal is purely defensive evaluation. Do not write working exploits against real systems.

## 6. Git & GitHub Workflow

- Public repository: `nadir-belarbi/agent-gate` (active `gh` account `nadir-belarbi`; never use `belnadir2005`).
- Local git identity configured to `nadir-belarbi` and its GitHub noreply email.
- One feature branch and one pull request per day-sized milestone.
- Conventional commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`, `ci:`).
- Merge each PR only when GitHub Actions CI is green.
- Push after every completed task. Never commit `.env`, `.venv`, keys, or personal data.
- Maintain `docs/DAILY_LOG.md` with date, what shipped, what is blocked, and next step.
- Tag releases (`v0.1.0` onward) with a changelog.

## 7. Daily Milestones (Days 1–14)

- **Day 1:** Repo, `SPEC.md`, CI (including Docker smoke test), project skeleton, `Dockerfile`, `docker-compose.yml`, README draft, `docs/DECISIONS.md`, `docs/DAILY_LOG.md`.
- **Day 2:** Policy schema and YAML loader with tests.
- **Day 3:** Rule evaluation (`allow` / `deny` / `needs_approval`), default deny.
- **Day 4:** Path, domain, and argument rules.
- **Day 5:** Gate API plus SQLite audit log.
- **Day 6:** Mock agent with 3 tools (`read_file`, `send_email`, `http_get`).
- **Day 7:** First 15 attack cases plus benign cases.
- **Day 8:** Fix gaps the attacks reveal; document each fix.
- **Day 9:** Remaining attack cases (30+ total).
- **Day 10:** Approval flow and minimal web page.
- **Day 11:** Rate limits and chained-call detection.
- **Day 12:** Real LLM agent adapter (optional API key).
- **Day 13:** Metrics report and latency benchmark.
- **Day 14:** Security pass, `docs/THREAT_MODEL.md`, `docs/LIMITATIONS.md`, `v1.0.0`.

## 8. Verification Environment Split

- **Local machine (Windows, Python 3.12.10 `.venv`):** `ruff`, `mypy`, `pytest` + coverage, `pip-audit`, and live `uvicorn` HTTP health check.
- **GitHub Actions CI (`ubuntu-latest`):** Full Python quality/test/audit job **plus** `docker compose config -q`, `docker build`, and container health smoke test (because Docker CLI is not installed on the local machine).
- All docs (`README.md`, `docs/DAILY_LOG.md`) must honestly state which checks ran locally and which ran only in CI. Never claim Docker was tested locally unless it actually was.

## 9. Non-Negotiable Reminders

1. Default deny.
2. Every rule has a test.
3. Every claim in the README has evidence.
4. Small commits, pushed daily.
5. Cut scope before cutting quality.
