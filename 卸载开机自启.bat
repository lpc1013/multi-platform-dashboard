@echo off
chcp 936 >nul 2>&1
setlocal
title 卸载看板开机自启

set "TASK=DashboardAnalysis_AutoStart"
set "NOPAUSE=0"
if /i "%~1"=="--no-pause" set "NOPAUSE=1"

powershell -NoProfile -ExecutionPolicy Bypass -Command "if (Get-ScheduledTask -TaskName '%TASK%' -ErrorAction SilentlyContinue) { exit 0 } else { exit 2 }" >nul 2>&1
if errorlevel 2 (
    echo [提示] 未找到自启任务 %TASK%，当前未设置开机自启，无需卸载。
    echo.
    if "%NOPAUSE%"=="0" pause
    exit /b 0
)

powershell -NoProfile -ExecutionPolicy Bypass -Command "Unregister-ScheduledTask -TaskName '%TASK%' -Confirm:$false -ErrorAction Stop" >nul 2>&1
if errorlevel 1 (
    echo [失败] 删除计划任务失败，请右键「以管理员身份运行」重试。
    echo.
    if "%NOPAUSE%"=="0" pause
    exit /b 1
)

echo [成功] 已取消开机自启（当前正在运行的看板服务不受影响）。
echo.
if "%NOPAUSE%"=="0" pause
exit /b 0
