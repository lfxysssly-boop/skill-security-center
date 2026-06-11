---
name: contract-test-skill
description: A minimal skill fixture for SSC contract testing. Use when testing Security Gate integration.
tags: [test, fixture, contract]
---

## Contract Test Skill

This is a minimal skill used by SSC's contract tests to verify Security Gate JSON output structure.

### Purpose

Validates that `security_scan.py --json` returns the expected fields:
- `name` (string)
- `scan` (object)
- `scan.findings` (array)
- `scan.critical` (number)
- `scan.high` (number)
- `scan.medium` (number)
- `scan.low` (number)

### Usage

```bash
python3 security_scan.py --audit contract-test-skill --json
```
