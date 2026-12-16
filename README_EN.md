# Skill Security Center (SSC)

> 🛡️ AI Agent Skill Security Scanner — Standard-library core

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

---

## ✨ Why SSC?

**Independent Infrastructure** — No AI Agent middleman, no token consumption, calls built-in security engine directly

**Self-Contained** — Security scanning engine built-in, no external skills or scripts needed, `git clone` and run

**Zero Dependencies** — The core uses the Python standard library. Explicitly register known local directories or read an existing compatible catalog. SSC does not install or execute skills.

---

## 🚀 Local workflow

Use `ssc catalog add NAME PATH` to explicitly register an existing local directory, or use an existing compatible `SSC_SKILLS_DIR/.index.json`. Registration does not scan or attest the skill. [The local walkthrough](docs/LOCAL_WORKFLOW.md) includes complete example input.

1. Create `skills/reading-notes/SKILL.md` with ordinary notes and `skills/reading-notes/helper.py` with `label = "reading notes"`.
2. Point `SSC_SKILLS_DIR` at that directory and `SSC_DATA_DIR` at a separate writable location. Install `python -m pip install .` in your environment.
3. Run `ssc catalog add reading-notes reading-notes --tag reading`, `ssc scan --all --json`, `ssc route "reading notes" --json`, and `ssc quality --json`. Inspect coverage; no high or critical findings is not a trust decision. Docs-only input is not a completed code/config scan.
4. Only after manually reviewing the skill, `ssc identity issue reading-notes --reviewed` can record its local content snapshot after a fresh covered scan. `ssc verify reading-notes` uses that local public key and checks the current indexed files. The certificate is not permission to run a skill.
5. `ssc watch --once --json` leaves one measurable check; `ssc status --json` shows its last recorded result. Unchanged means no rescan. Local notices and acknowledgements survive restarts.

The default core uses **26** regular expressions on supported code/config file types with deobfuscation preprocessing. Optional Bandit and Tree-sitter support static analysis for matching files. Other bundled components are not necessarily used by the default scan.

```bash
python -m pip install -r requirements-full.txt
python -m pip check
python -I scripts/check_optional.py
```

The smoke check uses the installed SSC on ordinary source fixtures and verifies file counts for the integrated layers. It does not verify malicious-input detection or isolation. Linux also needs `libmagic`; on Windows use a platform-compatible installation.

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
docker compose exec ssc ssc web --issue-token

# The full image is a CLI: it prints help by default, not a web service.
docker build -f Dockerfile.full -t ssc:full .
docker run --rm ssc:full
docker run --rm -i ssc:full python -I - < scripts/check_optional.py
```

Compose publishes only on the host loopback address. The images do not bundle user data or skills. To use existing skills, see the read-only mount example for `/app/skills` in `docker-compose.yml`. Both images use UID/GID 10001. **Back up existing volumes before upgrading** and check that this user can read and write `/app/data` and its contents. Building the image does not change ownership on an existing volume. Do not delete the old volume.

---

## How the pieces fit

`ssc/loader.py` reads the catalog and manages SQLite. The embedded scanner gets the indexed path. `ssc/router.py` ranks metadata and uses feedback. The local dashboard reads the same catalog and records. Registration, scanning, and identity verification are separate: `verify` requires an existing card and locally trusted signing key, not just a scan.

---

## 📊 Test Coverage

See the [CI run for the specific commit](https://github.com/lfxysssly-boop/skill-security-center/actions/workflows/ci.yml). Unit tests and image checks run separately. Existing Ruff findings have a baseline ceiling, not a clean lint result.

CI runs only the functional subset below, not the entire test suite.

```bash
python -m pip install -e ".[dev]"
python -m pytest tests/test_cli_entry.py tests/test_models.py tests/test_router.py tests/test_feedback.py tests/test_maintenance.py tests/test_workflow.py
```

---

## Usage boundaries

- `/health` is liveness only. `ssc doctor` checks local setup, without scanning the catalog.
- For the dashboard, run `ssc web --issue-token` and `ssc web` with the same data directory. Open the local root page and paste the token. New tokens do not revoke previous ones. Query-parameter auth remains for existing API clients; the page does not embed credentials and sends the token in the Authorization header.
- No findings is not a trust decision. Production exposure, real Agent integration, hostile inputs and isolation controls require separate evaluation.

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
ssc watch --once --json  # one check; --interval 30 keeps running

# Local diagnostics (requires a configured skill index)
ssc doctor

# Data maintenance
ssc maintenance --retention 90 --vacuum
```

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
