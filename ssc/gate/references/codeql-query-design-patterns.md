# CodeQL 查询设计模式（AST 模式）

CodeQL v2.25.5 Python TaintTracking API 不可用，只能用 AST 模式。以下是验证过的设计模式。

## 模式1：只标记危险源（path-traversal）

**问题**：标记所有 `open()` 调用会产生大量误报（11个全部误报）。

**解决方案**：只标记路径参数直接来自用户可控源的情况：

```ql
predicate hasUserControlledPath(Call c) {
  // input() 调用
  exists(Call input_call |
    input_call.getFunc().(Name).getId() = "input" and
    c.getAnArg() = input_call
  )
  // sys.argv
  or exists(Subscript sub |
    sub.getObject().(Attribute).getObject().(Name).getId() = "sys" and
    sub.getObject().(Attribute).getName() = "argv" and
    c.getAnArg() = sub
  )
  // os.environ.get()
  or exists(Call env_call |
    env_call.getFunc().(Attribute).getName() = "get" and
    env_call.getFunc().(Attribute).getObject().(Attribute).getName() = "environ" and
    c.getAnArg() = env_call
  )
}
```

**测试验证**：4/4 危险源全部检出，security-skill-gate 0 告警（正确）。

**AST 模式限制**：无法追踪变量赋值（`path = sys.argv[1]; open(path)` 检不出），仅匹配直接使用。

## 模式2：排除安全编码模式（taint-to-command）

```ql
// 排除 shlex.quote 转义
not exists(Call safe_call |
  safe_call.getFunc().(Attribute).getName() = "quote" and
  safe_call.getFunc().(Attribute).getObject().(Name).getId() = "shlex" and
  c.getAnArg() = safe_call
)

// 排除 subprocess 列表参数形式
not exists(Call list_call |
  list_call.getFunc().(Attribute).getName() = "run" and
  list_call.getFunc().(Attribute).getObject().(Name).getId() = "subprocess" and
  exists(list_call.getAnArg())
)
```

## 模式3：排除路径规范化函数

```ql
// 排除 os.path.join / abspath / normpath / realpath
not exists(Call norm_call |
  norm_call.getFunc().(Attribute).getName() in ["join", "abspath", "normpath", "realpath"] and
  c.getAnArg() = norm_call
)

// 排除 pathlib.Path 构造
not exists(Call path_call |
  path_call.getFunc().(Name).getId() in ["Path", "PurePath"] and
  c.getAnArg() = path_call
)

// 排除 Path / "file" 运算符
not exists(BinaryExpr binop |
  binop.getOp() instanceof Div and
  c.getAnArg() = binop
)
```

## 语义过滤器（codeql_filter.py）

双层过滤架构：
1. **快速正则**（13条规则，0ms）：匹配 os.path.join/shlex.quote/等安全模式
2. **ST 语义匹配**（14条描述，~100ms）：sentence-transformers 余弦相似度 > 0.65

效果：taint-to-command 11→0（全部过滤），path-traversal 11→0（查询本身已优化到 0）。

## 标准查询套件性能数据

50 条 Python 标准安全查询：
- **18 条 OK**（10-22秒/条）：CWE-022/078/079/089/094/113/116/117/1275/285/295/312/326/327/352/502/601/614
- **12 条超时**（>30秒/条）：CWE-020/020-ExternalAPIs/074/090/1004/209/215/377/611/643/730
- 超时原因：需要复杂 taint tracking，AST 模式下性能不足
- 解决方案：分批运行或排除慢查询
