@echo off
chcp 936 >nul 2>&1
setlocal EnableDelayedExpansion
title 安装看板开机自启

set "DIR=%~dp0"
set "TASK=DashboardAnalysis_AutoStart"
set "SERVER=%DIR%src\server.py"
set "NOPAUSE=0"
if /i "%~1"=="--no-pause" set "NOPAUSE=1"

if not exist "%SERVER%" (
    echo [错误] 未找到 src\server.py，请把本文件放在 dashboard_analysis 目录下。
    echo.
    if "%NOPAUSE%"=="0" pause
    exit /b 1
)

rem ===== 1) 找到带 requests 的 Python（与 启动看板.bat 同序）=====
set "PY="
call :try "%LOCALAPPDATA%\Python\pythoncore-3.14-64\python.exe"
if not defined PY for /f "delims=" %%I in ('where python 2^>nul') do if not defined PY call :trypath "%%~fI"
if not defined PY call :try "%LOCALAPPDATA%\Programs\Python\Python314\python.exe"
if not defined PY call :try "%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
if not defined PY call :try "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not defined PY call :try "%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
if not defined PY call :try "C:\Python314\python.exe"
if not defined PY call :try "C:\Python313\python.exe"
if not defined PY call :try "C:\Python312\python.exe"
if not defined PY (
    echo [错误] 没有找到可用的 Python（3.9+ 且已安装 requests）。
    echo        请先执行： pip install requests
    echo.
    if "%NOPAUSE%"=="0" pause
    exit /b 1
)

rem ===== 2) 取同目录的 pythonw.exe（无控制台窗口后台运行）=====
for %%I in ("%PY%") do set "PYW=%%~dpIpythonw.exe"
if not exist "%PYW%" (
    echo [错误] 未找到 pythonw.exe（应与 python.exe 同目录）：%PYW%
    echo.
    if "%NOPAUSE%"=="0" pause
    exit /b 1
)

echo [安装] 注册计划任务 %TASK%（当前用户登录后延迟 30 秒，后台无窗口启动看板）...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$a = New-ScheduledTaskAction -Execute '%PYW%' -Argument '%SERVER%' -WorkingDirectory '%DIR%src'; $t = New-ScheduledTaskTrigger -AtLogOn -User '%USERDOMAIN%\%USERNAME%'; $t.Delay = 'PT30S'; $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1); Register-ScheduledTask -TaskName '%TASK%' -Action $a -Trigger $t -Settings $s -Description '多平台账号看板：登录后延迟30秒后台启动本地服务 http://127.0.0.1:8799' -Force | Out-Null" >nul 2>&1
if errorlevel 1 (
    echo [失败] 计划任务注册失败：请确认当前账户有权创建任务，或右键「以管理员身份运行」重试。
    echo.
    if "%NOPAUSE%"=="0" pause
    exit /b 1
)

echo [成功] 已设置开机（登录）自启。
echo.
echo    任务名称： %TASK%
echo    启动方式： 登录后延迟 30 秒，pythonw 后台无窗口运行 src\server.py
echo    使用解释器： %PYW%
echo    常驻保障： 不限制运行时长、允许电池供电、异常退出 1 分钟后重启（最多 3 次）
echo    访问地址： http://127.0.0.1:8799
echo    立即试跑： schtasks /Run /TN "%TASK%"
echo    取消自启： 双击运行「卸载开机自启.bat」
echo.
if "%NOPAUSE%"=="0" pause
exit /b 0

rem ===== 探测子过程：能否 import requests =====
:try
if not exist "%~1" exit /b 1
"%~1" -c "import requests" >nul 2>&1
if errorlevel 1 exit /b 1
for %%I in ("%~1") do set "PY=%%~fI"
exit /b 0

:trypath
"%~1" -c "import requests" >nul 2>&1
if errorlevel 1 exit /b 1
for %%I in ("%~1") do set "PY=%%~fI"
exit /b 0
