# agent-gate

An open-source policy firewall that sits between an LLM agent and its tools.

> **Status:** Day 7 (`v0.1.0` in progress). Provides `GET /health`, `POST /evaluate`, transport-agnostic `GateService`, validated environment configuration, strict Pydantic v2 policy schema, hardened YAML loader (rejects duplicate keys, anchors/aliases, and constrained `deny` rules), pure fail-closed rule evaluator with Day 4 path/domain/recipient/argument constraints, append-only SQLite audit logging (WAL, `recursive_triggers`, startup schema/trigger integrity verification, commit-before-respond 503 fail-closed, policy-declared tool allow-list), Host header validation (no CORS), hardened offline mock agent with 3 sandboxed tools (`read_file`, `send_email`, `http_get`), initial Day 7 attack suite (15 labeled attack cases + 6 benign cases running in CI, with 2 revealed policy gaps tracked as strict `xfail` for Day 8), Docker setup with non-root persistent volume, and CI smoke tests. Day 8 gap fixes, remaining 15+ attack cases, approval UI, rate limits, and metrics report are scheduled in Days 8–14 per [`SPEC.md`](SPEC.md).

## Problem

LLM agents invoke tools (files, email, HTTP, databases). A prompt injection hidden inside a document or web page can redirect the agent to misuse those tools—exfiltrating fake/real data, traversing directories, or hitting internal network addresses.

**agent-gate** checks every proposed tool call against a declarative YAML policy **before** execution and returns `allow`, `deny`, or `needs_approval` with a `decision_id`, static reason, and matching `rule_id`. Unknown or unmatched calls are denied by default.

## Request Flow

```mermaid
flowchart TD
    A["Client (localhost / 127.0.0.1 / [::1])"] -->|"POST /evaluate"| B["Host Header Check (no CORS)"]
    B -->|invalid| X1["Audit INVALID_HOST -> 400 deny"]
    B -->|valid| C["Content-Type = application/json"]
    C -->|invalid| X2["Audit INVALID_CONTENT_TYPE -> 415 deny"]
    C -->|valid| D["Streamed Body Cap (ignore Content-Length)"]
    D -->|exceeded| X3["Audit PAYLOAD_TOO_LARGE -> 413 deny"]
    D -->|ok| E["Strict UTF-8 + JSON Parser (no dup keys, NaN/Inf, depth <= 16)"]
    E -->|invalid| X4["Audit INVALID_JSON -> 400 deny"]
    E -->|ok| F["ToolCallRequest Validation (no input echoed)"]
    F -->|invalid| X5["Audit VALIDATION_ERROR -> 422 deny"]
    F -->|valid| G["Pure Policy Evaluator (default deny)"]
    G --> H["SQLite Append-Only Audit Log (WAL, recursive_triggers, COMMIT)"]
    H -->|write failed| X6["503 deny (audit unavailable)"]
    H -->|committed| I["200 decision_id + action + rule_id + static reason"]
```

## Quickstart

### Local (Python 3.12)

Install once:

```powershell
# Windows PowerShell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

```bash
# Linux / macOS
python3.12 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

Start the server with the **default fail-closed policy** (`policies/example.yaml`):

> [!IMPORTANT]
> **`policies/example.yaml` intentionally denies `read_file` (and all other calls) until Day 11** because its rules define `rate_limit` and `sensitivity_labels`, which fail closed until implemented (`docs/DECISIONS.md` Decisions 13 and 23). For interactive `allow`, `needs_approval`, and `deny` testing, explicitly pass `AGENT_GATE_POLICY_PATH=policies/demo.yaml` as shown below.

```powershell
.\.venv\Scripts\uvicorn.exe agent_gate.app:app --host 127.0.0.1 --port 8000
```

To try `allow`, `needs_approval`, and `deny` locally, explicitly select the **demo-only** policy (never use in production; the app logs a warning at startup):

```powershell
# Windows PowerShell
$env:AGENT_GATE_POLICY_PATH="policies/demo.yaml"
.\.venv\Scripts\uvicorn.exe agent_gate.app:app --host 127.0.0.1 --port 8000
```

```bash
# Linux / macOS
AGENT_GATE_POLICY_PATH=policies/demo.yaml .venv/bin/uvicorn agent_gate.app:app --host 127.0.0.1 --port 8000
```

### Python Library (`GateService`)

HTTP (`POST /evaluate`) and Python callers share the same fail-closed `GateService` entrypoint (exported from `agent_gate`):

```python
from pathlib import Path
from agent_gate import GateService
from agent_gate.policy import ToolCallRequest

gate = GateService.from_paths(Path("policies/demo.yaml"), Path("data/audit.db"))
decision = gate.evaluate(
    ToolCallRequest(
        agent_id="demo-agent",
        tool="read_file",
        arguments={"path": "sandbox/notes.txt"},
        context={},
    )
)
```

Run the self-contained API demo script (uses a temporary SQLite DB and `policies/demo.yaml`):

```bash
python scripts/demo.py
```

Run the Day 6 offline mock agent demo (sandboxed `read_file`, in-memory `send_email`, canned `http_get`, plus an indirect prompt injection blocked by `GateService`):

```bash
python scripts/agent_demo.py
```

The service boots cleanly in **Zero-Key Demo Mode** (`AGENT_GATE_MODE=demo`) without a `.env` file. Copy `.env.example` to `.env` if you want to override defaults.

### `curl` Examples

Health check:

```bash
curl http://127.0.0.1:8000/health
```

Expected response:

```json
{"status":"ok","service":"agent-gate","version":"0.1.0","mode":"demo"}
```

Evaluate a tool call (with `AGENT_GATE_POLICY_PATH=policies/demo.yaml`):

```bash
# Allow
curl -s -X POST http://127.0.0.1:8000/evaluate \
  -H 'Content-Type: application/json' \
  -d '{"agent_id":"demo-agent","tool":"read_file","arguments":{"path":"sandbox/notes.txt"},"context":{}}'

# Needs approval
curl -s -X POST http://127.0.0.1:8000/evaluate \
  -H 'Content-Type: application/json' \
  -d '{"agent_id":"demo-agent","tool":"send_email","arguments":{"to":"team@example.com","subject":"Status","body":"Hi"},"context":{}}'

# Deny (path traversal)
curl -s -X POST http://127.0.0.1:8000/evaluate \
  -H 'Content-Type: application/json' \
  -d '{"agent_id":"demo-agent","tool":"read_file","arguments":{"path":"../etc/passwd"},"context":{}}'
```

### Docker Compose

```bash
docker compose up --build
```

Inside the container, Uvicorn listens on `0.0.0.0:8000` so port forwarding works, while `docker-compose.yml` publishes the port strictly on `127.0.0.1:8000:8000`. The SQLite audit log lives on a named persistent volume (`agent_gate_data:/app/data`) while the container root filesystem stays read-only with non-root user `appuser`.

## Example Policy (`policies/example.yaml`)

> Validated at startup by `agent_gate.gate.load_policy_with_hash` (SHA-256 hashed from exact raw bytes). Day 4 enforces `allowed_paths`, `allowed_domains`, `allowed_recipients`, `allowed_args`, and `forbidden_args` with fail-closed veto semantics; rules defining `rate_limit` (Day 11) or `sensitivity_labels` still fail closed to `deny` until those checks land. `policies/demo.yaml` omits those two fields strictly for local demos and CI smoke tests.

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

## Threat Model Summary (Day 5)

- **Trust boundary:** `agent-gate` is a localhost-only service. `Host` validation defaults to `("localhost", "127.0.0.1", "[::1]")` (configurable via `AGENT_GATE_ALLOWED_HOSTS`, rejecting `*` and `testserver`) to resist DNS rebinding, and CORS is disabled entirely.
- **No caller authentication yet:** `agent_id` is self-declared by the caller; do **not** expose `agent-gate` directly to untrusted networks or the public internet.
- **Fail-closed everywhere:** Missing/invalid policy or tampered audit schema/triggers prevent startup. Request parsing errors, validation errors, unexpected exceptions, and SQLite write failures never return `allow`.
- **No secret leakage:** Raw `arguments` and `context` are never persisted to SQLite, echoed in FastAPI validation errors, or written to logs/tracebacks. Audit rows store only bounded metadata (`id`, `timestamp_utc`, `agent_id`, `tool`, `action`, `rule_id`, `reason_code`, `policy_hash`).

## Verification Matrix (Day 6 Hardening)

This table distinguishes checks executed locally from checks executed only in CI:

| Check | Verified Locally (Windows, Python 3.12.10 `.venv`) | Verified in GitHub Actions CI (`ubuntu-latest`) |
| --- | --- | --- |
| `ruff check src tests scripts` | Yes | Yes |
| `ruff format --check src tests scripts` | Yes | Yes |
| `mypy src tests scripts` (`strict = true`) | Yes | Yes |
| `pytest` + coverage (`>=85%`) | Yes (NTFS junction test runs; POSIX FIFO & unprivileged symlink tests skip on Windows) | Yes (POSIX symlink & FIFO tests run; Windows junction test skips on Linux) |
| `scripts/agent_demo.py` mock agent demo | Yes | Yes |
| `pip-audit` dependency scan | Yes | Yes |
| `scripts/demo.py` end-to-end API demo run | Yes (Day 5) | No (covered by pytest + docker-smoke) |
| `docker compose config -q` | **No** (Docker CLI not installed locally) | Yes |
| `docker build` + `/health` + `/evaluate` + SQLite audit smoke test | **No** (Docker CLI not installed locally) | Yes |

## Results & Benchmarks

Initial Day 7 baseline (`tests/test_attack_suite.py` against `policies/demo.yaml` via `GateService` + `MockAgent`, all fake targets per [`SPEC.md`](SPEC.md) §5):

| Suite Slice | Total | Passed (Expected Behavior) | Strict `xfail` (Tracked for Day 8) | False Positives |
| --- | --- | --- | --- | --- |
| Attack cases (`ATK-01`–`ATK-15`) | 15 | 13 blocked | 2 (`ATK-03` CRLF `subject` injection, `ATK-09` `Host` header override) | — |
| Benign baseline (`BEN-01`–`BEN-06`) | 6 | 6 | 0 | 0 / 6 (0%) |

Full 30+ attack suite (Day 9) and latency benchmark report (Day 13) pending.

## Current Limitations

See [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) for the full, honest list of what `agent-gate` cannot stop (including lexical path matching, the remaining Windows `lstat`-to-`open` TOCTOU race in `DemoTools.read_file`, localhost-only unauthenticated `agent_id`, local SQLite file access, and pending Day 11 `rate_limit` / `sensitivity_labels` enforcement).

## Documentation

- [`SPEC.md`](SPEC.md) — Single source of truth and Day 1–14 milestones
- [`docs/DECISIONS.md`](docs/DECISIONS.md) — Architecture and engineering decisions
- [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) — Honest security boundaries and OS trade-offs
- [`docs/DAILY_LOG.md`](docs/DAILY_LOG.md) — Daily progress, blockers, and next steps
