# Security Policy

## Threat Model

SSC scans AI Agent skills for security threats before installation.
It operates in a zero-trust model: all skills are untrusted until scanned.

## Security Boundaries

### What SSC CAN detect
- Hardcoded secrets (API keys, tokens, passwords)
- Command injection patterns
- Data exfiltration attempts
- Destructive operations (rm -rf, disk wipe)
- Obfuscated malicious code (base64, hex encoding)
- Supply chain attacks (typosquatting, known malicious packages)
- Inconsistent skill descriptions vs implementation

### What SSC CANNOT detect
- Novel zero-day exploits
- Sophisticated obfuscation (control flow flattening)
- OS kernel-level attacks
- Social engineering
- Logic bombs with complex trigger conditions

## Sandbox Security

| Layer | Mode | Security Level |
|-------|------|----------------|
| L1 | WASM (wasmtime) | Isolation depends on runtime and configuration |
| L2 | Process + AuditHook | Process isolation, blocks most attacks |
| L3 | AuditHook only | Behavior capture only, no isolation |

**Default**: L2 (Process isolation)

**Limitations**:
- L2 cannot prevent kernel-level escape attacks
- `resource` module is Unix-only; on Windows, L2 skips resource limits but does not degrade to L3
- Audit hooks only capture Python-level calls; cannot block native system calls or fork

## Reporting Vulnerabilities

If you discover a security vulnerability in SSC, please report it responsibly:

1. **DO NOT** open a public GitHub issue
2. Use a verified private maintainer contact or GitHub private vulnerability reporting if enabled.
3. Include: description, reproduction steps, impact assessment
4. We aim to acknowledge within 48 hours and patch within 7 days

## Security Audit History

| Date | Auditor | Scope | Result |
|------|---------|-------|--------|
| 2026-06 | Internal | Full codebase | 70 attack tests passed |

## Environment Variables

All paths are configurable via SSC_* environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| SSC_SKILLS_DIR | ~/.ssc/skills | Skills directory |
| SSC_DATA_DIR | ./data | Data directory (identity cards, DB) |
| SSC_BACKUP_DIR | SSC_DATA_DIR/backups | Backup directory |
| SSC_WEB_HOST | 127.0.0.1 | Web server host |
| SSC_WEB_PORT | 18861 | Web server port |
| SSC_MAX_WORKERS | 3 | Concurrent scan workers |