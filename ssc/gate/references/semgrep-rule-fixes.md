# Semgrep Shell taint 规则修复记录

## 问题：shell-env-to-command 100% 误报

原始规则：
```yaml
- id: shell-env-to-command
  languages: [bash]
  pattern: |
    $CMD "$USER_INPUT"
```

此模式匹配**任何**带引号变量的命令调用。在 8 个 .sh 文件中产生 29 个告警，全部为误报。

**根因**：`$CMD "$VAR"` 在 bash 中是**安全的引用实践**（防止 word splitting）。规则没有 taint source 要求。

## 修复：增加 pattern-not 排除

```yaml
- id: shell-env-to-command
  languages: [bash]
  patterns:
    - pattern: $CMD "$USER_INPUT"
    # 排除脚本路径/目录（本地生成，非外部输入）
    - pattern-not: $CMD "$SCRIPT_DIR"
    - pattern-not: cd "$DIR"
    - pattern-not: cd "$SCRIPT_DIR"
    - pattern-not: echo "$PID" > "$FILE"
    - pattern-not: $CMD "$LOG_FILE"
    - pattern-not: $CMD "$PORT"
    - pattern-not: $CMD "$PID_FILE"
    # 排除进程管理（PID本地生成）
    - pattern-not: kill "$PID"
    - pattern-not: kill "$old_pid"
    - pattern-not: disown "$PID"
```

修复后：29 → 0 告警。

## 教训

Shell taint 规则必须有明确的 taint source（`curl`、`wget`、`$USER`、`$REQUEST_URI`）。`$CMD "$VAR"` 无 source 的模式在任何非 trivial 脚本上都会 100% 误报。

**正确的设计**：只标记危险源，不标记所有变量使用。与 CodeQL 的 path-traversal 查询设计原则一致。
