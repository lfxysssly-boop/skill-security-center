# Skill Security Center (SSC)

> 🛡️ AI Agent Skill Security Scanner — Standard-library core

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

---

## ✨ Why SSC?

**Independent Infrastructure** — No AI Agent middleman, no token consumption, calls built-in security engine directly

**Self-Contained** — Security scanning engine built-in, no external skills or scripts needed, `git clone` and run

**Zero Dependencies** — Core 42 threat detection rules implemented in pure Python stdlib, no pip install required

---

## 🚀 Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/lfxysssly-boop/skill-security-center.git
cd skill-security-center

# 2. Check the command line, then start the local service
python -m ssc --help
python -m ssc web
```

In another terminal, run `curl -fsS http://127.0.0.1:18861/health`. HTTP 200 and `status: ok` mean the server responds. This does not verify the dashboard, authentication or scanning.

`python -m ssc doctor` checks the local environment. It requires `SSC_SKILLS_DIR` (default `~/.ssc/skills`) and an existing `.index.json` there. A missing index causes a nonzero exit even on a live server. Use a dedicated writable data directory and avoid running diagnostics from an unrelated working directory.

---

## 🛡️ Defense Layers & Installation

SSC's defense system is split into **core layers** (always available) and **enhanced layers** (require additional dependencies):

| Layer | Capability | Dependency | Install Command |
|-------|-----------|------------|-----------------|
| Core | 42 regex patterns + deobfuscation + supply chain | None (Python stdlib) | No extra install |
| Core | Audit hook + identity signing | None | No extra install |
| Enhanced | Bandit AST deep analysis | bandit | `pip install bandit` |
| Enhanced | Tree-sitter multi-language parsing | tree_sitter_languages | `python -m pip install tree_sitter==0.21.3 tree_sitter_languages==1.10.2` |
| Enhanced | YARA malicious pattern matching | yara-python | `pip install yara-python` |
| Enhanced | Binary file detection | python-magic | `pip install python-magic` |
| Enhanced | WASM dynamic sandbox | wasmtime | `pip install wasmtime` |
| Enhanced | CodeQL data flow analysis | CodeQL CLI | See [CodeQL releases](https://github.com/github/codeql-cli-binaries/releases) |
| Enhanced | Semgrep taint tracking | semgrep | `pip install semgrep` |
| Enhanced | CodeT5 semantic analysis | torch + transformers | `pip install torch transformers` |

**Optional Python dependencies** (excludes the CodeQL CLI, Semgrep and CodeT5):

```bash
python -m pip install -r requirements-full.txt
python -m pip check
python -I scripts/check_optional.py
```

The check parses a simple Python assignment to verify Tree-sitter compatibility. Linux also needs the system `libmagic` library. On Windows, use a compatible libmagic distribution; Linux image builds do not verify Windows support.

---

## 📦 Installation

### Bare Metal

```bash
git clone https://github.com/lfxysssly-boop/skill-security-center.git
cd skill-security-center

# Install the CLI and development dependencies in a virtual environment
python -m pip install -e ".[dev]"
ssc --help
```

### Docker

```bash
docker compose build
docker compose up -d --wait
curl -fsS http://127.0.0.1:18861/health
docker compose logs --tail 20 ssc

# The full image is a CLI: it prints help by default, not a web service.
docker build -f Dockerfile.full -t ssc:full .
docker run --rm ssc:full
docker run --rm -i ssc:full python -I - < scripts/check_optional.py
```

Compose publishes only on the host loopback address. The images do not bundle user data or skills. To use existing skills, see the read-only mount example for `/app/skills` in `docker-compose.yml`. Both images use UID/GID 10001. **Back up existing volumes before upgrading** and check that this user can read and write `/app/data` and its contents. Building the image does not change ownership on an existing volume. Do not delete the old volume.

---

## 🏗️ Architecture

```
SSC (Fully Self-Contained)
├── ssc/gate/                    ← Built-in security engine (42 rules, zero deps)
│   ├── security_scan.py         ← Main scanner (integrates all sub-modules)
│   ├── code_patterns.py         ← AST code pattern recognition (file I/O, HTTP, etc.)
│   ├── deobfuscator.py          ← Deobfuscation (base64/hex/string concat restoration)
│   ├── supply_chain_checker.py  ← Supply chain detection (Levenshtein typosquatting)
│   ├── identity_signer.py       ← Identity card ECDSA signing
│   ├── sandbox.py               ← Three-tier degraded sandbox (WASM/process/audit hook)
│   ├── isolation.py             ← Scan isolation + audit hooks
│   ├── binary_checker.py        ← Binary file detection
│   ├── codet5_analyzer.py       ← ML code analysis (optional, needs torch)
│   ├── bandit_scanner.py        ← Bandit AST deep scan (optional, needs pip install bandit)
│   ├── tree_sitter_scanner.py   ← Multi-language AST parsing (optional, needs pip install tree_sitter)
│   ├── yara_scanner.py          ← YARA rule matching (optional, needs pip install yara-python) ⚠️ Not implemented
│   ├── codeql_runner.py         ← CodeQL interface (optional, needs GitHub CodeQL CLI) ⚠️ Not implemented
│   ├── semgrep_runner.py        ← Semgrep interface (optional, needs pip install semgrep) ⚠️ Not implemented
│   └── references/              ← Threat pattern docs
├── ssc/scanner.py               ← Calls built-in engine
├── ssc/router.py                ← BM25 + Feedback Boost
├── ssc/web_server.py            ← Token auth + dashboard + /health + /api/metrics
├── ssc/alerts.py                ← Alert notifications
└── data/                        ← User private data (identity cards, scan records)
```

---

## 📊 Test Coverage

See the [CI run for the specific commit](https://github.com/lfxysssly-boop/skill-security-center/actions/workflows/ci.yml). Unit tests and image checks run separately. Existing Ruff findings have a baseline ceiling, not a clean lint result.

CI runs only the functional subset below, not the entire test suite.

```bash
python -m pip install -e ".[dev]"
python -m pytest tests/test_cli_entry.py tests/test_models.py tests/test_router.py tests/test_feedback.py tests/test_maintenance.py
```

---

## ⚠️ Capability Boundary

### Sandbox Execution Environment

Under zero-dependency constraints, SSC provides a three-tier degraded execution environment:

| Tier | Mode | Description | Security |
|------|------|-------------|----------|
| L1 | `wasmtime` | True WASM sandbox (requires `pip install wasmtime`) | Isolation depends on runtime and configuration |
| L2 | `process` | Process-level isolation + audit hook (default) | ⚠️ Blocks most common malicious behaviors |
| L3 | `audit_hook_only` | Pure behavior capture, no process isolation | ⚠️ Only captures Python-level calls |

**Default mode**: L2 (process-level isolation)

**Trigger condition**: Automatically enabled when scan finds critical/high severity threats

**Limitations**:
- L2 process-level isolation blocks most common malicious behaviors, but **cannot defend against kernel-level escape attacks**
- `resource` module is Unix-only; on Windows/WSL, L2 skips resource limits but does not degrade to L3
- Audit hooks can only capture Python-level calls, **cannot prevent native system calls or fork**

**Recommendation**: If your environment contains high-value sensitive data, consider additional dedicated sandbox solutions (e.g., gVisor, Firecracker).

### Other Limitations

- **Optional enhancement modules**: Bandit AST, tree-sitter, CodeT5 degrade gracefully when unavailable
- **Supply chain detection**: Levenshtein distance typosquatting has false positive risk, requires manual confirmation
- **Deobfuscation**: Supports hex/base32/base64 recursive decoding and string concatenation restoration, but cannot handle advanced obfuscation (e.g., control flow flattening)

---

## 🛠️ Usage

### Configuration

SSC supports configuration via environment variables (`SSC_*` prefix):

| Variable | Default | Description |
|----------|---------|-------------|
| `SSC_SKILLS_DIR` | `~/.ssc/skills` | Skills directory path |
| `SSC_DATA_DIR` | `./data` | Data directory path (identity cards, scan records) |
| `SSC_WEB_HOST` | `127.0.0.1` | Web server listen address |
| `SSC_WEB_PORT` | `18861` | Web server port |
| `SSC_MAX_WORKERS` | `3` | Concurrent scan workers |

### Common Commands

```bash
# System status
ssc status

# Scan all skills
ssc scan --all

# Scan single skill
ssc scan --skill example-skill

# Start Web UI
ssc web --port 18861

# Start daemon
ssc watch --interval 30

# Local diagnostics (requires a configured skill index)
ssc doctor

# Data maintenance
ssc maintenance --retention 90 --vacuum
```

### Optional Enhancements

SSC core is zero-dependency. These are optional enhancements:

| Package | Purpose | Without it |
|---------|---------|------------|
| `bandit` | Python AST deep scan | Skip AST layer, use regex |
| `tree_sitter` | Multi-language AST | Skip, use regex |
| `python-magic` | File type detection | Skip binary detection |
| `yara-python` | YARA rule matching | Skip YARA rules |
| `torch` + `transformers` | ML code analysis | Skip CodeT5 analysis |

---

## 📊 Performance Baseline (SLO)

| Metric | Target | Measured |
|--------|--------|----------|
| Cache hit scan | < 1.0s | 0.3s |
| First full scan | < 60s | 37s |
| Memory usage | < 100MB | 30.5MB |
| Cache hit rate | > 95% | 98.2% |
| Docker image | < 200MB | 179MB |

---

## 📚 Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Security Policy](docs/SECURITY.md)
- [Windows Compatibility](docs/WINDOWS_COMPAT_REPORT.md)

---

## 🤝 Contributing

Contributions welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md).

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
