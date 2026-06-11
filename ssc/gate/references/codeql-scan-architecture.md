# CodeQL 扫描架构

## 脚本位置
`~/.hermes/scripts/codeql-scan.sh`

## 数据库缓存机制

```
~/.hermes/codeql-db/<skill_name>/
├── db-python/          # Python CodeQL 数据库
│   ├── created         # 时间戳文件（用于缓存判断）
│   └── ...             # CodeQL 数据库文件
└── db-js/              # JavaScript CodeQL 数据库
    ├── created
    └── ...
```

**缓存判断逻辑：**
1. 检查 `db-python/created` 文件的 mtime
2. 与 `$SKILL_DIR` 下所有 `.py` 文件的最大 mtime 比较
3. 如果数据库比所有源文件都新 → 跳过构建，直接运行查询
4. 否则 → 重建数据库，更新 `created` 时间戳

## 查询架构

### 自定义 6 条查询（AST 模式）
目录：`~/.hermes/codeql-queries/python/`

| 查询 | ID | 检测内容 | Sanitizer |
|------|-----|----------|-----------|
| taint-to-command | custom/command-injection | os.system, subprocess shell=True, eval/exec | shlex.quote, subprocess 列表参数 |
| path-traversal-to-write | custom/path-traversal | open(), os.makedirs(), os.rename/remove | 字符串字面量, os.path.join, abspath/normpath |
| deserialize-to-exec | custom/deserialize-rce | pickle/marshal/shelve | — |
| secret-to-network | custom/secret-to-network | 硬编码密钥 | — |
| sql-injection-taint | custom/sql-injection | SQL execute + 字符串拼接 | — |
| dynamic-import | custom/dynamic-import | __import__, importlib | — |

### 标准查询套件（50 条）— 已集成
本地副本：`~/.hermes/codeql-queries/python-standard/`
原始来源：`~/.hermes/codeql-repo/python/ql/src/Security/`
涵盖 CWE-022/078/079/089/094 等 OWASP Top 10

**集成方式：** 从 repo 复制到本地目录 + 创建独立 `qlpack.yml`（`codeql/python-all: "*"`）
运行时用 `--additional-packs="$HOME/.codeql/packages"` 让 CLI 发现已安装的依赖包。

```bash
# 正确的调用方式
codeql database analyze "$DB_DIR" "$HOME/.hermes/codeql-queries/python-standard/CWE-078" \
    --additional-packs="$HOME/.codeql/packages" \
    --format=sarif-latest --output="$sarif" --quiet
```

**⚠️ 已知限制：**
- 50 条全跑非常慢（首次编译每条 5-30s），建议只跑关键 CWE 子集（078/089/094/022/079）
- `${workspace}` 依赖在 CLI 中不可用，必须用 `--additional-packs` 指向 `~/.codeql/packages/`
- 标准查询用 taint tracking（不在我们的 AST 限制内），某些查询可能无结果

## 语义过滤层（codeql_filter.py）

**位置：** `~/.hermes/scripts/codeql_filter.py`

**原理：** CodeQL AST 模式匹配无法区分"有安全处理的调用"和"裸调用"。语义过滤器在 SARIF 输出后做二次判断，将已做安全处理的告警降级为"已缓解"。

**双层过滤：**
1. **快速正则层**（0 延迟）：13 条规则匹配 `os.path.join`、`shlex.quote`、`subprocess.run([list])`、`tempfile`、`logging`、`json.dumps` 等
2. **语义兜底层**（sentence-transformers all-MiniLM-L6-v2）：14 条安全模式描述，余弦相似度 >0.65 判定为已缓解

**源码上下文增强：** 读取告警行 ±3 行源码，提高匹配准确率（SARIF 中的 message 太短，需要实际代码上下文）

**使用方式：**
```bash
# 对 SARIF 结果做语义过滤
python3 ~/.hermes/scripts/codeql_filter.py /tmp/codeql-results/<skill>/

# 输出示例
{
  "total_findings": 22,
  "total_confirmed": 3,    # 真实风险
  "total_mitigated": 19,   # 已缓解（安全模式）
  "queries": {
    "python-path-traversal-to-write": {"total": 11, "confirmed": 2, "mitigated": 9},
    "python-taint-to-command": {"total": 11, "confirmed": 1, "mitigated": 10}
  }
}
```

**集成到 security_scan.py：** 在 `_run_dataflow_analysis()` 返回结果后调用 `filter_codeql_results()` 过滤。

**验证结果（security-skill-gate）：**
| 查询 | 过滤前 | 过滤后 | 降幅 |
|------|:---:|:---:|:---:|
| path-traversal | 11 | 2 | -82% |
| taint-to-command | 11 | 1 | -91% |
| 总计 | 22 | 3 | -86% |

## CodeQL v2.25.5 API 限制

**不可用的 API：**
- `TaintTracking::Sanitizer` — 不存在
- `TaintTracking::Configuration` — 不存在
- `DataFlow::CallNode` — 不存在
- `DataFlow::ListExpr` — 不存在
- `BoolLiteral` — 不存在
- `ClassType` — 不存在

**可用的 API：**
- `Call` — 函数调用节点
- `Attribute` — 属性访问（`a.b`）
- `Name` — 标识符
- `NameConstant` — 布尔/None 常量
- `StrConst` — 字符串字面量（已弃用但可用）
- `Keyword` — 关键字参数

**Sanitizer 实现模式：**
```ql
// 不用 TaintTracking::Sanitizer，用 not exists(...) 排除
not exists(Call safe_call |
  safe_call.getFunc().(Attribute).getName() = "safe_func" and
  c.getAnArg() = safe_call
)
```

## 常见 Bug

### `&& --quiet` 语法错误
bash 中 `command --flag >/dev/null 2>&1 &&` 后面跟 `--flag; then`，`--flag` 会被当作独立命令。
**修复：** 用 `;` 替代 `&&`。

### `--no-sandbox` 不识别
`codeql database analyze` 不接受此选项。

### stderr 重定向导致构建消息混入 stdout
CodeQL 的构建日志输出到 stdout，需要 `>/dev/null 2>&1` 重定向到 stderr。
