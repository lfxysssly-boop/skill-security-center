# 批量身份证颁发

## 问题

新安装的skills没有身份证（registry JSON），导致审计时无法对比hash。

## 快速批量颁发

跳过CodeT5/数据流分析，只做基础扫描+身份证：

```python
import sys, json, re
from pathlib import Path
from datetime import datetime, timezone, timedelta

gate_dir = Path.home() / ".hermes/skills/security/security-skill-gate/scripts"
sys.path.insert(0, str(gate_dir))

from shared_config import SCANNABLE_EXTS, SKIP_DIRS, REGISTRY_DIR
from security_scan import scan_skill_dir, compute_dir_hash, compute_file_hash, THREAT_PATTERNS, extract_usage_from_skill_md

REGISTRY_DIR.mkdir(parents=True, exist_ok=True)

for skill_dir in all_skills_to_register:
    skill_md = skill_dir / "SKILL.md"
    scan_result = scan_skill_dir(skill_dir)
    md_content = skill_md.read_text(encoding='utf-8', errors='ignore')

    # 快速提取元信息
    version = "unknown"
    m = re.search(r'^version:\s*(.+)$', md_content, re.MULTILINE)
    if m: version = m.group(1).strip().strip('"\'')
    # ... 其他字段类似

    card = {
        "name": skill_dir.name,
        "hash": compute_dir_hash(skill_dir),
        "scan_result": "passed" if scan_result["critical"] == 0 else "blocked",
        "threats_found": scan_result["total"],
        # ... 完整字段见 security_scan.py generate_identity_card()
    }

    reg_file = REGISTRY_DIR / f"{skill_dir.name}.json"
    with open(reg_file, 'w', encoding='utf-8') as f:
        json.dump(card, f, ensure_ascii=False, indent=2)
```

## 注意事项

1. **跳过security目录**：security-skill-gate自身不需要身份证
2. **快速模式**：跳过CodeT5（慢）和数据流分析（CodeQL/Semgrep），只做正则扫描
3. **已有身份证跳过**：检查 `REGISTRY_DIR / f"{name}.json"` 是否存在
4. **security分类单独处理**：批量脚本通常跳过security/目录，需要单独补发

## 验证

```bash
# 检查遗漏
for skill in $(find ~/.hermes/skills -name "SKILL.md" -type f); do
    name=$(basename $(dirname "$skill"))
    [ ! -f ~/.hermes/skills/security/security-skill-gate/registry/$name.json ] && echo "缺失: $name"
done
```
