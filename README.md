# agent-gate

An open-source policy firewall that sits between an LLM agent and its tools.

> **Status:** Day 4 (`v0.1.0` in progress). Currently provides the FastAPI service factory, validated environment configuration, `/health` endpoint, strict Pydantic v2 policy schema, hardened YAML loader (rejects duplicate keys, anchors/aliases, and constrained `deny` rules), pure fail-closed rule evaluator with Day 4 path/domain/recipient/argument constraint enforcement (`src/agent_gate/policy/`), example policy (`policies/example.yaml`), Docker setup, and CI pipeline. Gate API + SQLite audit log, demo agent, attack suite, approval UI, rate limits, and metrics report are scheduled in Days 5–14 per [`SPEC.md`](SPEC.md).

## Problem

LLM agents invoke tools (files, email, HTTP, databases). A prompt injection hidden inside a document or web page can redirect the agent to misuse those tools—exfiltrating fake/real data, traversing directories, or hitting internal network addresses.

**agent-gate** checks every proposed tool call against a declarative YAML policy **before** execution and returns `allow`, `deny`, or `needs_approval` with a reason and the matching `rule_id`. Unknown or unmatched calls are denied by default.

## Architecture (Target Design)

```mermaid
flowchart LR
    A[LLM Agent] -->|"tool call (agent_id, tool, args, context)"| B[agent-gate API / Library]
    B --> C[YAML Policy Engine]
    C -->|default deny| D{Decision}
    D -->|allow| E[Tool Execution]
    D -->|deny| F[Blocked + Reason]
    D -->|needs_approval| G[SQLite Approval Queue]
    G --> H[Minimal Approval UI]
    B --> I[SQLite Audit Log]
```

## Quickstart

### Local (Python 3.12)

```powershell
# Windows PowerShell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\uvicorn.exe agent_gate.app:app --host 127.0.0.1 --port 8000
```

```bash
# Linux / macOS
python3.12 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/uvicorn agent_gate.app:app --host 127.0.0.1 --port 8000
```

The service boots cleanly in **Zero-Key Demo Mode** (`AGENT_GATE_MODE=demo`) without a `.env` file. Copy `.env.example` to `.env` if you want to override defaults.

Verify health:

```bash
curl http://127.0.0.1:8000/health
```

Expected response:

```json
{"status":"ok","service":"agent-gate","version":"0.1.0","mode":"demo"}
```

### Docker Compose

```bash
docker compose up --build
```

## Example Policy (Day 2 Schema)

> Validated by `agent_gate.policy.load_policy` (`policies/example.yaml`). Day 4 enforces `allowed_paths`, `allowed_domains`, `allowed_recipients`, `allowed_args`, and `forbidden_args` with fail-closed veto semantics; rules defining `rate_limit` (Day 11) or `sensitivity_labels` still fail closed to `deny` until those checks land (`SPEC.md` milestones).

```yaml
version: 1
default_action: deny
require_approval_for_writes: true

rules:
  - id: read-sandbox-files
    tool: read_file
    action: allow
    allowed_paths: ["./sandbox"]
    forbidden_args: ["follow_symlinks"]
    sensitivity_labels: ["public", "internal"]
    rate_limit:
      max_calls: 30
      window_seconds: 60

  - id: http-get-example-domain
    tool: http_get
    action: allow
    allowed_domains: ["example.com"]
    allowed_args:
      method: ["GET"]

  - id: email-requires-approval
    tool: send_email
    action: needs_approval
    is_write: true
    allowed_recipients: ["@example.com"]
    forbidden_args: ["bcc"]
```

## Verification Matrix (Day 4)

This table distinguishes checks executed locally from checks executed only in CI:

| Check | Verified Locally (Windows, Python 3.12.10 `.venv`) | Verified in GitHub Actions CI (`ubuntu-latest`) |
| --- | --- | --- |
| `ruff check src tests` | Yes | Yes |
| `ruff format --check src tests` | Yes | Yes |
| `mypy src tests` (`strict = true`) | Yes | Yes |
| `pytest` + coverage (`>=85%`) | Yes | Yes |
| `pip-audit` dependency scan | Yes | Yes |
| Live `uvicorn` `/health` HTTP check | Yes | Covered by container smoke test |
| `docker compose config -q` | **No** (Docker CLI not installed locally) | Yes |
| `docker build` + container `/health` smoke test | **No** (Docker CLI not installed locally) | Yes |

## Results & Benchmarks

Pending Days 7–13 (attack suite of 30+ labeled cases, benign baseline, false-positive rate, and latency benchmark).

## Current Limitations

- Through Day 4, the HTTP server only exposes `GET /health`; the Gate API and SQLite audit log land on Day 5, and `rate_limit` / `sensitivity_labels` remain fail-closed until their milestones.
- Path matching is purely lexical (zero filesystem access) so Windows and Linux behave identically; symlinks inside an allowed directory cannot be detected at policy-evaluation time and must be guarded by tool execution.
- Even when complete, a deterministic policy firewall cannot catch every semantic prompt injection or compromise outside its interception boundary. Full analysis will live in `docs/LIMITATIONS.md` and `docs/THREAT_MODEL.md` (Day 14).

## Documentation

- [`SPEC.md`](SPEC.md) — Single source of truth and Day 1–14 milestones
- [`docs/DECISIONS.md`](docs/DECISIONS.md) — Architecture and engineering decisions
- [`docs/DAILY_LOG.md`](docs/DAILY_LOG.md) — Daily progress, blockers, and next steps
