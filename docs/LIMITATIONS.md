# Known Limitations

`agent-gate` is a defensive policy firewall for LLM agent tool calls. This document states honestly what it **cannot** stop and where OS or design trade-offs remain.

## 1. Policy Evaluation Is Lexical Only (No Filesystem or DNS Resolution)

- `src/agent_gate/policy/matchers.py` performs purely lexical checks with zero filesystem or network I/O so policy decisions are deterministic across Windows and Linux.
- Consequently, the policy engine itself cannot inspect symlinks, NTFS junctions, hardlinks, or DNS rebinding targets. Tool implementations must enforce execution-time defenses (such as `DemoTools.read_file`'s symlink/junction rejection and containment checks).

## 2. Windows Filesystem TOCTOU Race in `DemoTools.read_file`

- On **POSIX** (Linux/macOS), `DemoTools.read_file` opens `sandbox_root` and walks each path component with `dir_fd`, `os.O_DIRECTORY`, `os.O_NOFOLLOW`, and `os.O_NONBLOCK`, then calls `os.fstat(fd)` (`stat.S_ISREG`) before reading. This eliminates path-component symlink TOCTOU races and prevents blocking on FIFOs.
- On **Windows**, Python/Win32 does not expose POSIX `dir_fd` + `O_NOFOLLOW` openat semantics. `DemoTools.read_file` rejects symlinks and NTFS reparse points/junctions (`os.lstat`, `st_reparse_tag != 0`, `Path.is_symlink()`, `Path.is_junction()`) on `sandbox_root` and every path component before `resolve(strict=True)` and `os.open`, followed by `os.fstat(fd)`. **A narrow TOCTOU window remains on Windows** between the `lstat`/`resolve` checks and `os.open` if a concurrent local process with write access to the sandbox replaces a path component with a symlink or junction in between.
- On both POSIX and Windows, **hardlinks** created inside the sandbox pointing to an external inode cannot be distinguished from normal files by path inspection alone (creating a hardlink requires OS-level permission on the target file).

## 3. Caller Identity & Network Trust Boundary

- `agent_id` is self-declared; there is no cryptographic caller authentication or RBAC yet.
- `agent-gate` is designed for localhost-only binding (`127.0.0.1` / `localhost` / `[::1]`) with `Host` header validation and no CORS. Do **not** expose it directly to untrusted networks or the public internet.

## 4. SQLite Append-Only Audit Guarantees

- `AuditLogger` enforces `BEFORE UPDATE` and `BEFORE DELETE` abort triggers, `PRAGMA recursive_triggers = ON` (blocking `INSERT OR REPLACE`), `WAL` mode, `synchronous = FULL`, and strict startup schema/trigger verification.
- **Direct local filesystem write access defeats SQLite triggers:** a local attacker who can write to `audit.db` can drop triggers, alter bytes, or delete the database file.
- **Disk exhaustion:** every decision (including rejected requests) commits an audit row before responding. Without rate limiting (scheduled for Day 11), request flooding can fill disk, after which fail-closed auditing denies all calls (`503` over HTTP, `AuditWriteError` / `GATE_ERROR` in Python).

## 5. Audit Log Identifier Channels

- Raw `arguments` and `context` are never stored in SQLite, logged, or echoed in validation errors.
- Only concrete tool names explicitly declared in the loaded policy (`rule.tool != "*"`) are written to `audit_log.tool`; undeclared or invalid tool names are recorded as `<unknown>`.
- **Audit trade-off:** a tool name the policy doesn't declare is logged as `<unknown>`, so the audit log doesn't show what was attempted.
- Valid `agent_id` strings (matching `^[A-Za-z0-9][A-Za-z0-9._:-]*$`, up to 128 chars) are still stored in `audit_log.agent_id` because `agent_id` is self-declared.

## 6. Mock Agent Semantics & Snapshot Bounds

- **`executed=True` means the tool was called, not that it succeeded.** It also appears, with an error, when the sandbox refuses a read (or any other tool execution fails after the gate returned `allow`).
- **The agent snapshot limits depth and node count, but not string length.** `_snapshot_json_object()` bounds nesting depth (`16`) and total container/value node count (`4096`), but an individual string argument is not length-capped at the snapshot layer (tool-specific bounds apply only inside `DemoTools`).

## 7. Prompt Injection & Policy Scope

- `agent-gate` cannot prevent an LLM from being tricked into making a **policy-allowed** tool call with malicious content inside an allowed field (for example, summarizing untrusted text into an email sent to an allowed recipient after approval).
- `rate_limit` (Day 11), `sensitivity_labels`, and multi-step chained-call detection (Day 11) are not enforced yet and currently fail closed to `deny`.
- The Day 6 `MockAgent` is a deterministic offline harness (`Zero-Key Demo Mode`); real LLM adapter integration is scheduled for Day 12.
