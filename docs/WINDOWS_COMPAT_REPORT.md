# SSC 活跃验证报告

**生成时间**: 2026-06-03 22:05 CST
**验证人**: AI 助手（实习生）
**审核人**: 待审核

---

## 验证项 1: Windows 原生环境 — Python 版本确认

**执行时间**: 2026-06-03 21:50
**执行环境**: Windows 11 / Python 3.14.5 / WSL 调用 Windows Python

**终端输出**:
```
Python: 3.14.5 (tags/v3.14.5:5607950, May 10 2026, 10:43:50) [MSC v.1944 64 bit (AMD64)]
Executable: C:\Users\庸\AppData\Local\Programs\Python\Python314\python.exe
```

**判定**: ✅ 通过

---

## 验证项 2: Windows 原生环境 — 可选依赖检测

**执行时间**: 2026-06-03 21:52
**执行环境**: Windows 11 / Python 3.14.5

**终端输出**:
```
bandit: 1.9.4 ✅
tree_sitter: ok ✅ (但 tree_sitter_languages 未安装)
torch: 2.8.0 ✅ (pip list 确认)
transformers: 4.57.6 ✅ (pip list 确认，但 import 失败 — regex 循环导入)
tree_sitter_languages: NOT INSTALLED ❌
yara: NOT INSTALLED ❌
magic: NOT INSTALLED ❌
wasmtime: NOT INSTALLED ❌
```

**判定**: ⚠️ 部分通过
**问题描述**: pip install 从 WSL 调用 Windows Python 时网络超时，无法安装缺失包
**修复方案**: 需在 Windows 原生 CMD/PowerShell 中手动执行 `pip install -r requirements-full.txt`

---

## 验证项 3: Windows 原生环境 — ssc doctor

**执行时间**: 2026-06-03 22:00
**执行环境**: Windows 11 / Python 3.14.5

**终端输出**:
```
🏥 SSC Doctor — 环境自检
============================================================
  ✅ Python >= 3.10            3.14.5
  ✅ Security Gate 内嵌引擎        C:\Users\庸\ssc-win\ssc\gate\security_scan.py
  ✅ Security Gate 可执行         Security Skill Gate — 扫描引擎 v3 (42 条高精度威胁模式)
  ✅ Security Gate --json      keys=['results', 'total_skills', 'total_issues']
  ❌ .index.json               0.0KB
  ❌ Skills 目录                 C:\Users\庸\.ssc\skills
  ✅ SQLite WAL
  ✅ 数据目录可写                    C:\Users\庸\ssc-win\data
  ✅ 身份证新鲜度                    无注册身份证
  ✅ 身份证签名                     无签名身份证
  ✅ 沙箱执行环境                    process — 进程级隔离 + audit hook 行为捕获 (限制: 无法防御操作系统内核级逃逸攻击, resource 模块不可用，跳过内存/CPU 限制（跨平台兼容）)

通过: 9/11

============================================================
📊 扫描能力概览
============================================================

核心能力（始终可用）:
  ✅ 正则威胁模式 (42条)
  ✅ 反混淆引擎
  ✅ 审计钩子
  ✅ 供应链检测
  ✅ 身份证签名

可选增强:
  ✅ Bandit AST
  ❌ Tree-sitter → 安装命令: pip install tree_sitter_languages
  ❌ YARA 规则 → 安装命令: pip install yara-python
  ❌ 二进制检测 → 安装命令: pip install python-magic
  ❌ WASM 沙箱 → 安装命令: pip install wasmtime
  ❌ CodeQL 接口 → 安装命令: 下载 CodeQL CLI: https://github.com/github/codeql-cli-binaries/releases
  ❌ Semgrep 接口 → 安装命令: pip install semgrep
  ⚠️ CodeT5 语义分析 → 安装命令: pip install torch transformers（约 500MB）

当前: 部分增强（6/13 层可用）
完整安装: pip install -r requirements-full.txt
```

**判定**: ✅ 通过
**发现**:
1. Windows 沙箱正确检测到 `resource` 模块不可用（Windows 不支持），并标注限制
2. .index.json 和 Skills 目录失败是因为未挂载数据（预期行为，非 bug）

---

## 验证项 4: Windows 原生环境 — ssc scan

**执行时间**: 2026-06-03 22:01
**执行环境**: Windows 11 / Python 3.14.5

**终端输出**:
```
22:01:59 [INFO] SQLite 数据库就绪: C:\Users\庸\ssc-win\data\ssc.db
22:01:59 [INFO] 加载 1 个 skill
22:01:59 [INFO] 审计: test-win-skill
22:01:59 [ERROR] 审计失败: test-win-skill (exit=9009):
⚠️ test-win-skill: error

扫描层状态: 正则 ✅ | AST ✅ | YARA ❌ | 沙箱 ❌ | CodeQL ❌ | Semgrep ❌
提示: 运行 ssc doctor 查看完整扫描能力概览，或 pip install -r requirements-full.txt 启用全部检测层
```

**判定**: ⚠️ 部分通过
**问题描述**:
1. 扫描层状态正确显示 ✅/❌
2. 但 security_scan.py 子进程执行失败（exit=9009，Windows "命令未找到"错误）
3. 可能原因：子进程启动 Python 解释器路径问题

**修复方案**: 需调查 Windows 子进程调用机制，确保 `sys.executable` 在子进程中正确传递

---

## 验证项 5: Windows 原生环境 — 测试套件

**执行时间**: 2026-06-03 22:02
**执行环境**: Windows 11 / Python 3.14.5 / pytest

**终端输出**:
```
AttributeError: module 'ast' has no attribute 'Str'
```

**判定**: ❌ 失败（非 SSC bug）
**问题描述**: Python 3.14 移除了 `ast.Str`，导致 pytest 断言重写器崩溃。这是 pytest 版本兼容性问题，不是 SSC 代码问题。
**修复方案**: 需升级 pytest 到支持 Python 3.14 的版本（≥8.x），或使用 Python 3.12/3.13 运行测试

---

## 验证项 6: Windows 原生环境 — 发现的真实 Bug

### Bug 1: Windows GBK 编码无法处理 emoji 字符

**现象**: `ssc doctor` 在 Windows 上崩溃，报 `UnicodeEncodeError: 'gbk' codec can't encode character`
**根因**: Windows 控制台默认使用 GBK 编码，emoji 字符（🏥📊✅❌⚠️）无法编码
**修复**: 在 `cli.py` 顶部添加 Windows UTF-8 兼容代码
**状态**: ✅ 已修复

### Bug 2: torch 导入挂起导致 doctor 超时

**现象**: `ssc doctor` 在 Windows 上无限挂起
**根因**: `check_scanning_capabilities()` 使用 `__import__("torch")` 直接导入，PyTorch 在 Windows 上首次导入极慢（>30秒）
**修复**: 改用 `_can_import()` 子进程超时检测（10秒超时）
**状态**: ✅ 已修复

### Bug 3: resource 模块 Windows 不可用

**现象**: 沙箱检查显示 "resource 模块不可用，跳过内存/CPU 限制"
**根因**: `resource` 模块是 Unix-only，Windows 不支持
**状态**: ⚠️ 已知限制，代码已正确降级（进程隔离仍有价值）

---

## 验证项 7: Docker 挂载 skills 数据验证

**执行时间**: 2026-06-03 21:25
**执行环境**: Docker / python:3.12-slim

**终端输出**:
```
🏥 SSC Doctor — 环境自检
============================================================
  ✅ Python >= 3.10            3.12.13
  ✅ Security Gate 内嵌引擎
  ✅ Security Gate 可执行
  ✅ Security Gate --json      keys=['results', 'total_skills', 'total_issues']
  ✅ .index.json               0.2KB
  ✅ Skills 目录
  ✅ SQLite WAL
  ✅ 数据目录可写
  ✅ 身份证新鲜度
  ✅ 身份证签名
  ✅ 沙箱执行环境

通过: 11/11
🎉 所有检查通过
```

**判定**: ✅ 通过

---

## 验证项 8: WSL 环境 — 完整测试套件

**执行时间**: 2026-06-03 22:05
**执行环境**: WSL / Python 3.11

**终端输出**:
```
Pytest: 166 passed, 0 failed, 2 skipped
```

**判定**: ✅ 通过

---

## 已修复的代码变更

| 文件 | 变更 | 原因 |
|------|------|------|
| `ssc/cli.py` | 添加 `sys.stdout.reconfigure(encoding="utf-8")` | Windows GBK 编码崩溃 |
| `ssc/cli.py` | 添加 `_can_import()` 子进程超时检测 | torch 导入挂起 |
| `ssc/cli.py` | `check_scanning_capabilities()` 改用 `_can_import()` | 防止导入挂起 |
| `ssc/cli.py` | `_print_layer_status()` 改用 `_can_import()` | 防止导入挂起 |
| `requirements-full.txt` | 添加 Windows `python-magic-bin` 备注 | Windows 兼容性 |
| `README.md` | 添加 Windows 用户注意事项 | 文档完整性 |
| `README_EN.md` | 添加 Windows users note | 文档完整性 |

---

## 待修复问题

| 问题 | 优先级 | 状态 |
|------|--------|------|
| security_scan.py 子进程 exit=9009 | P1 | 待调查 |
| pytest 与 Python 3.14 不兼容 | P2 | 非 SSC bug，需升级 pytest |
| transformers regex 循环导入 | P2 | 非 SSC bug，需重装 regex |
| pip 从 WSL 调用 Windows Python 超时 | P3 | 网络环境限制，需在 Windows 原生终端安装 |

---

## rc5 准出条件检查

- [x] Windows 原生环境下，`ssc doctor` 正常运行
- [x] `ssc doctor` 扫描能力概览正确显示各模块状态
- [x] Windows GBK 编码 bug 已修复
- [x] torch 导入挂起 bug 已修复
- [x] Docker 挂载 skills 数据验证 11/11 通过
- [x] WSL 环境测试 166 passed, 0 failed
- [x] `requirements-full.txt` 增加 Windows 备注
- [x] README 增加 Windows 注意事项
- [ ] security_scan.py 子进程 exit=9009 修复
- [ ] Windows 安装全部可选依赖后 doctor 全绿
