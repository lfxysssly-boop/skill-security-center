# Changelog

All notable changes to this project will be documented in this file.

## [1.0.0] - 2026-06-04

### Added
- 42 high-precision threat detection rules (regex-based)
- Deobfuscation engine (entropy detection + recursive base64/base32/hex decoding)
- Supply chain security checker (typosquatting + multi-language audit)
- ECDSA identity card signing/verification (pure Python P-256)
- Three-layer sandbox degradation (WASM -> process isolation -> audit hook)
- BM25 skill router with Chinese-English mixed tokenization
- JobManager with concurrency control, circuit breaker, and auto-recovery
- Web dashboard with token authentication
- SQLite WAL mode with atomic writes
- CLI with 11 subcommands (scan, route, quality, verify, status, doctor, web, watch, feedback, maintenance, whitelist)
- Docker support (Dockerfile + docker-compose.yml)
- Windows compatibility (ssc.bat + install scripts)
- 164+ tests including 70 attack tests

### Fixed
- job_manager.py: Fixed SubprocessProvider -> EmbeddedProvider reference error
- supply_chain_checker.py: Removed hardcoded HERMES_HOME path
- shared_config.py: BACKUP_DIR now uses SSC_BACKUP_DIR env var
- .gitignore: Enhanced to exclude all sensitive files (data/, *.key, *.pem, *.env)
- README.md: Fixed encoding, added Windows instructions, softened zero-dependency claim

### Security
- Private keys excluded from git tracking
- All sensitive data paths configurable via SSC_* environment variables
- Token-based web authentication
- Audit hooks for sensitive system calls