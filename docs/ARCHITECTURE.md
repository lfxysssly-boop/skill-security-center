# SSC Architecture

## System Overview

SSC is a standalone security scanning platform for AI Agent skills.
It operates without requiring an AI agent or consuming API tokens.

## Layer Architecture

```text
CLI / Web UI
    |
Scanner Layer (SecurityGateProvider protocol, CachedScanner, JobManager)
    |
Security Engine (26 regex patterns and deobfuscation; optional Bandit/Tree-sitter)
    |
Optional components (not implicitly part of a scan)
    |
Data Layer (SQLite WAL, JSON index, identity cards)
```

## Key Design Decisions

1. **Zero core dependencies** - All core functionality uses Python stdlib only
2. **SecurityGateProvider protocol** - Abstract interface for future HTTP/gRPC replacement
3. **Three-layer sandbox degradation** - WASM -> Process -> AuditHook
4. **Pure Python ECDSA** - P-256 curve implementation without crypto libraries
5. **BM25 router** - Information retrieval algorithm for skill matching

## Module Map

| Module | Purpose |
|--------|---------|
| cli.py | 11 subcommands (scan, route, quality, etc.) |
| config.py | Immutable config with SSC_* env var overrides |
| models.py | Pure dataclasses (ScanResult, JobResult, etc.) |
| scanner.py | SecurityGateProvider protocol + CachedScanner |
| job_manager.py | Concurrency control + circuit breaker |
| router.py | BM25 skill routing with feedback boost |
| gate/security_scan.py | Core static code/config scan (26 regex patterns) |
| gate/sandbox.py | Three-layer sandbox executor |
| gate/identity_signer.py | ECDSA identity card signing |
| gate/deobfuscator.py | Entropy detection + recursive decoding |
| gate/supply_chain_checker.py | Multi-language dependency auditing |
