@echo off
REM SSC 启动脚本 (Windows)
REM 用法: ssc.bat <command> [args]
REM 将所有参数安全转发到 WSL（支持含空格的参数）

set "SSC_ARGS="
:parse
if "%~1"=="" goto run
set "SSC_ARGS=%SSC_ARGS% "%~1""
shift
goto parse

:run
wsl.exe -d Ubuntu -- bash -c "cd ~/ssc && python3 -m ssc %SSC_ARGS%"
