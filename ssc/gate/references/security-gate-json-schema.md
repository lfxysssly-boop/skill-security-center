# Security Gate JSON Output Schema

## --audit <name> --json

```json
{
  "name": "skill-name",
  "scan": {
    "skill_dir": "/absolute/path/to/skill",
    "files_scanned": 21,
    "files_skipped": 0,
    "findings": [
      {
        "severity": "critical|high|medium|low",
        "rule": "rule_id",
        "file": "relative/path/to/file.py",
        "line": 42,
        "category": "sensitive_leak|command_injection|destructive|data_exfil|other",
        "description": "问题描述"
      }
    ],
    "critical": 0,
    "high": 1,
    "medium": 0,
    "low": 0,
    "total": 1,
    "by_category": {"command_injection": 1}
  },
  "hash_check": null
}
```

`hash_check` 为 null 表示无篡改，非 null 表示检测到篡改。

## --audit-all --json

```json
{
  "results": [
    {
      "name": "skill-name",
      "scan": { /* 同上 */ },
      "hash_check": null
    }
  ],
  "total_skills": 571,
  "total_issues": 3
}
```

## <path> --json (安装前扫描)

```json
{
  "name": "skill-name",
  "scan": { /* 同上 */ },
  "hash_check": null,
  "consistency": {
    "skill_dir": "/path",
    "skill_name": "skill-name",
    "md_claims": {"total_claims": 5, "features": ["功能1", "功能2"]},
    "code_analysis": {"functions": 10, "classes": 3, "external_calls": 5},
    "consistency": {
      "verified": ["功能1"],
      "unverified": ["功能2"],
      "needs_review": [],
      "unmentioned": ["内部函数"]
    },
    "scores": {
      "verified_count": 1,
      "unverified_count": 1,
      "needs_review_count": 0,
      "unmentioned_count": 1,
      "total_claims": 5
    },
    "usage_commands": ["python3 script.py --mode quick"],
    "verdict": "✅ 1/5 声称已验证"
  }
}
```

## 解析注意事项

1. stdout 可能有 stderr 前缀（如 `[ST] sentence-transformers 加载失败`），用 `stdout.find("{")` 定位 JSON
2. 退出码: 有 critical 发现时 returncode=1，否则 0
3. --audit-all 输出可能很大（571 个 skill × 每个 ~1KB ≈ 500KB+）
