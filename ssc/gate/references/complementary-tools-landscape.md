# Complementary Security Tools — NemoClaw & Runtime Sandboxing

## NemoClaw (NVIDIA)

**Repo:** https://github.com/NVIDIA/NemoClaw (20k+ stars, Apache 2.0, alpha)
**What:** Reference stack for running AI agents inside NVIDIA OpenShell sandboxes.
**Supported agents:** OpenClaw (default), Hermes.

### Key Capabilities (runtime, NOT static scanning)
- OpenShell container sandbox (k3s-based)
- Network policy / egress control (baseline rules, operator approval flow)
- Sandbox hardening (capability drops, process limits, container security)
- Routed inference (build | openai | anthropic | gemini | ollama | nim-local | vllm | custom)
- Guided onboarding wizard + lifecycle management CLI
- Blueprint YAML configuration

### Prerequisites
- Node.js ≥22.16, npm ≥10
- Docker Engine / Docker Desktop / Colima
- Minimum 8GB RAM (sandbox image ~2.4GB compressed, k3s + daemon need headroom)
- Tested platforms: Linux (Docker), macOS (Colima/Docker Desktop), WSL2 (Docker Desktop WSL backend)

### Installation
```bash
export NEMOCLAW_AGENT=hermes
curl -fsSL https://www.nvidia.com/nemoclaw.sh | bash
# Non-interactive: set NEMOCLAW_NON_INTERACTIVE=1 + provider env vars
```

### How It Complements security-skill-gate

| Dimension | security-skill-gate | NemoClaw |
|-----------|-------------------|----------|
| **When** | Pre-install (before code enters Hermes) | Runtime (while agent executes) |
| **What** | Static code analysis (SAST, AST, data flow) | Container isolation, network policy |
| **Threat model** | Malicious skill code, hardcoded secrets, supply chain | Agent sandbox escape, data exfil, unauthorized network |
| **Analogy** | Food safety inspection before it enters your kitchen | Locked kitchen with cameras while cooking |

### Integration Vision
```
Skill source → [security-skill-gate scan] → PASS → Install to Hermes
                                                     ↓
                                     [NemoClaw sandbox] → Isolated execution
```

Both layers are needed: NemoClaw does NOT scan code; security-skill-gate does NOT isolate runtime.

## Other Complementary Tools

| Tool | Layer | What it does | Relation |
|------|-------|-------------|----------|
| Hermes `security.tirith_enabled` | Runtime audit | Runtime policy enforcement | Different from pre-install SAST |
| Hermes `security.redact_secrets` | Output | Secret redaction in agent output | security-skill-gate = input, this = output |
| Hermes `approvals.mode` | Execution | User approval before tool execution | Execution-time gate, not install-time |
| Hermes `curator` | Lifecycle | Skill lifecycle management | Manages versions, security-skill-gate manages safety |
