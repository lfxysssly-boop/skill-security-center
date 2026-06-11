@echo off
chcp 65001 >nul
setlocal enabledelayedexpansion

echo ============================================================
echo  SSC Windows 完整验证脚本 (rc7)
echo ============================================================
echo.

:: ─── 步骤 1: 检查 Python 版本 ─────────────────────────────────
echo [步骤 1/6] 检查 Python 版本...

:: 查找所有 Python
set PY312=
set PY_DEFAULT=
for /f "tokens=*" %%i in ('where python 2^>nul') do (
    "%%i" --version 2>&1 | findstr /C:"3.12" >nul && set PY312=%%i
    if "!PY_DEFAULT!"=="" set PY_DEFAULT=%%i
)

:: 获取默认 Python 版本
if not "%PY_DEFAULT%"=="" (
    for /f "tokens=2" %%v in ('"%PY_DEFAULT%" --version 2^>^&1') do set DEFAULT_VER=%%v
) else (
    echo ❌ 未找到 Python
    pause
    exit /b 1
)

echo 当前默认 Python: %DEFAULT_VER%

:: 版本检查逻辑
if not "%PY312%"=="" (
    echo ✅ 找到 Python 3.12: %PY312%
    set PYTHON=%PY312%
    goto :python_ok
)

:: 没有 3.12，检查版本是否 > 3.12
echo.
echo ⚠️  警告：未找到 Python 3.12
echo.
echo Python %DEFAULT_VER% 的问题：
echo   - yara-python 无预编译 wheel，需 C 编译器才能安装
echo   - tree-sitter-languages 无预编译 wheel，需 C 编译器才能安装
echo   - semgrep 无预编译 wheel
echo.
echo 建议安装 Python 3.12 以获得完整的可选依赖支持：
echo   下载地址: https://www.python.org/downloads/release/python-31210/
echo.
echo 是否继续使用 Python %DEFAULT_VER%？(部分增强层可能无法安装)
choice /c YN /m "继续 (Y) / 退出 (N)"
if errorlevel 2 (
    echo 已退出。请安装 Python 3.12 后重新运行。
    pause
    exit /b 1
)
set PYTHON=%PY_DEFAULT%
echo 继续使用 Python %DEFAULT_VER%...

:python_ok
echo.

:: ─── 步骤 2: 创建虚拟环境 ─────────────────────────────────────
echo [步骤 2/6] 创建虚拟环境...
if exist ssc-venv (
    echo 虚拟环境已存在，跳过创建
) else (
    "%PYTHON%" -m venv ssc-venv
    if errorlevel 1 (
        echo ❌ 创建虚拟环境失败
        pause
        exit /b 1
    )
    echo ✅ 虚拟环境创建成功
)

:: 激活虚拟环境
call ssc-venv\Scripts\activate.bat
set PIP=ssc-venv\Scripts\pip.exe
set PY=ssc-venv\Scripts\python.exe

:: ─── 步骤 3: 安装 SSC ─────────────────────────────────────────
echo.
echo [步骤 3/6] 安装 SSC 核心依赖...
%PIP% install -e . -q 2>&1
echo.

:: ─── 步骤 4: 安装可选依赖 ─────────────────────────────────────
echo [步骤 4/6] 安装可选依赖 (使用清华镜像源)...
echo.

echo   [1/5] tree-sitter-languages
%PIP% install tree-sitter-languages -i https://pypi.tuna.tsinghua.edu.cn/simple --timeout 120 -q 2>&1
%PY% -c "import tree_sitter_languages; print('  ✅ tree_sitter_languages OK')" 2>nul || echo   ❌ tree-sitter-languages FAILED (可能需要 Python 3.12)

echo   [2/5] yara-python
%PIP% install yara-python -i https://pypi.tuna.tsinghua.edu.cn/simple --timeout 120 -q 2>&1
%PY% -c "import yara; print('  ✅ yara-python OK')" 2>nul || echo   ❌ yara-python FAILED (可能需要 Python 3.12)

echo   [3/5] python-magic-bin
%PIP% install python-magic-bin -i https://pypi.tuna.tsinghua.edu.cn/simple --timeout 120 -q 2>&1
%PY% -c "import magic; print('  ✅ python-magic-bin OK')" 2>nul || echo   ❌ python-magic-bin FAILED

echo   [4/5] wasmtime
%PIP% install wasmtime -i https://pypi.tuna.tsinghua.edu.cn/simple --timeout 120 -q 2>&1
%PY% -c "import wasmtime; print('  ✅ wasmtime OK')" 2>nul || echo   ❌ wasmtime FAILED

echo   [5/5] semgrep
%PIP% install semgrep -i https://pypi.tuna.tsinghua.edu.cn/simple --timeout 180 -q 2>&1
%PY% -c "import semgrep; print('  ✅ semgrep OK')" 2>nul || echo   ❌ semgrep FAILED (可能需要 Python 3.12)

:: ─── 步骤 5: 运行 ssc doctor ──────────────────────────────────
echo.
echo [步骤 5/6] 运行 ssc doctor...
%PY% -m ssc doctor

:: ─── 步骤 6: 运行测试套件 ─────────────────────────────────────
echo.
echo [步骤 6/6] 运行测试套件...
%PIP% install pytest pytest-cov -q 2>&1
%PY% -m pytest tests/ -v --tb=short 2>&1

echo.
echo ============================================================
echo  验证完成！请将以上输出完整复制给小青梅
echo ============================================================
pause
