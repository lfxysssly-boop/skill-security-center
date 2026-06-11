@echo off
chcp 65001 >nul
echo ========================================
echo  SSC Windows 可选依赖安装脚本
echo  Python: %1
echo ========================================
set PYTHON=%1
if "%PYTHON%"=="" set PYTHON=python

echo.
echo [1/5] tree-sitter-languages
%PYTHON% -m pip install tree-sitter-languages -i https://pypi.tuna.tsinghua.edu.cn/simple --timeout 120
%PYTHON% -c "import tree_sitter_languages; print('OK')" 2>nul && echo ✅ tree-sitter-languages || echo ❌ tree-sitter-languages FAILED

echo.
echo [2/5] yara-python
%PYTHON% -m pip install yara-python -i https://pypi.tuna.tsinghua.edu.cn/simple --timeout 120
%PYTHON% -c "import yara; print('OK')" 2>nul && echo ✅ yara-python || echo ❌ yara-python FAILED

echo.
echo [3/5] python-magic-bin (Windows 版 python-magic)
%PYTHON% -m pip install python-magic-bin -i https://pypi.tuna.tsinghua.edu.cn/simple --timeout 120
%PYTHON% -c "import magic; print('OK')" 2>nul && echo ✅ python-magic-bin || echo ❌ python-magic-bin FAILED

echo.
echo [4/5] wasmtime
%PYTHON% -m pip install wasmtime -i https://pypi.tuna.tsinghua.edu.cn/simple --timeout 120
%PYTHON% -c "import wasmtime; print('OK')" 2>nul && echo ✅ wasmtime || echo ❌ wasmtime FAILED

echo.
echo [5/5] semgrep
%PYTHON% -m pip install semgrep -i https://pypi.tuna.tsinghua.edu.cn/simple --timeout 180
%PYTHON% -c "import semgrep; print('OK')" 2>nul && echo ✅ semgrep || echo ❌ semgrep FAILED

echo.
echo ========================================
echo  安装完成，运行验证...
echo ========================================
%PYTHON% -c "
import sys
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
packages = [
    ('tree_sitter_languages', 'tree_sitter_languages'),
    ('yara-python', 'yara'),
    ('python-magic-bin', 'magic'),
    ('wasmtime', 'wasmtime'),
    ('semgrep', 'semgrep'),
]
ok = 0
for pkg_name, import_name in packages:
    try:
        __import__(import_name)
        print(f'✅ {pkg_name}: OK')
        ok += 1
    except:
        print(f'❌ {pkg_name}: FAILED')
print(f'\n结果: {ok}/5 成功')
"
echo.
echo 结果已输出，请复制给小青梅！
pause
