# v5.0 五层审计方法论

## 审计流程

### Layer 1: 篡改检测
```python
from security_scan import compute_dir_hash, verify_against_registry
current_hash = compute_dir_hash(skill_dir)
check = verify_against_registry(skill_name, current_hash)
# check = None → 无身份证或哈希匹配
# check = dict → 哈希不匹配（篡改）
```

### Layer 2: 安全扫描（三层）
```python
# 第一层：正则（42 条）
from security_scan import scan_skill_dir
result = scan_skill_dir(skill_dir)

# 第二层：Bandit AST（120+ 检查器）
from bandit_scanner import scan_with_bandit
bandit = scan_with_bandit(skill_dir)
# bandit['findings'] 是 list，用 len() 判断

# 第二层：Tree-sitter（18 条规则）
from tree_sitter_scanner import scan_with_tree_sitter
ts = scan_with_tree_sitter(skill_dir)
# ts['findings'] 是 list
```

### Layer 3: 功能漂移（含语义对齐）
```python
from function_extractor import extract_skill_functions
from consistency_checker import check_consistency
fa = extract_skill_functions(skill_dir)
consistency = check_consistency(skill_dir, fa)
# consistency['scores']['unverified_count'] > 0 → 有漂移
# 语义对齐自动在关键词匹配失败时触发
```

### Layer 4: 更新检查
```python
from update_checker import check_all_updates
updates = check_all_updates()
# updates['updatable'] → 可更新列表
```

### Layer 5: v5.0 新模块
```python
# 代码模式
from code_patterns import recognize_patterns
patterns = recognize_patterns(skill_dir)
# patterns['total_matches'] → 总匹配数
# patterns['summary'] → {pattern_id: {name, count}}

# 供应链
from supply_chain_checker import check_supply_chain
sc = check_supply_chain(skill_dir)
# sc['dependencies'] → 依赖数（int 或 list，需类型判断）

# 二进制
from binary_checker import check_binary
bins = check_binary(skill_dir)
# bins['binaries'] → 二进制文件数（int 或 list）
```

## 返回值注意事项

| 模块 | 字段 | 实际类型 | 判断方式 |
|------|------|----------|----------|
| bandit | `findings` | `list` | `len(findings) > 0` |
| tree_sitter | `findings` | `list` | `len(findings) > 0` |
| patterns | `total_matches` | `int` | `> 0` |
| supply_chain | `dependencies` | `int` 或 `list` | `isinstance()` 判断 |
| binary | `binaries` | `int` 或 `list` | `isinstance()` 判断 |

## 全量审计脚本模板

```python
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from shared_config import SKILLS_DIR, SKIP_DIRS

skills = []
for cat in sorted(SKILLS_DIR.iterdir()):
    if not cat.is_dir(): continue
    for sd in sorted(cat.iterdir()):
        if not sd.is_dir() or not (sd/'SKILL.md').exists(): continue
        skills.append(sd)

# Layer 1-4: 用 audit_single_skill() 或直接调用各模块
# Layer 5: 逐模块扫描有 Python 代码的 skill
py_skills = [sd for sd in skills if list(sd.rglob('*.py'))]
```
