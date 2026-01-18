@echo off
REM Windows 安装脚本 - 主机行为监控模块
REM 请以管理员权限运行此脚本

echo ========================================
echo 主机行为监控模块 - Windows 安装程序
echo ========================================
echo.

REM 检查管理员权限
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [错误] 需要管理员权限！
    echo 请右键点击此脚本，选择"以管理员身份运行"
    pause
    exit /b 1
)

echo [1/4] 安装 Python 依赖...
pip install -r requirements.txt
if %errorLevel% neq 0 (
    echo [错误] Python 依赖安装失败
    pause
    exit /b 1
)

echo.
echo [2/4] 检查 Sysmon...

REM 检查 Sysmon 是否已安装
sc query Sysmon64 >nul 2>&1
if %errorLevel% equ 0 (
    echo [提示] Sysmon 已安装
    
    REM 更新配置
    echo [3/4] 更新 Sysmon 配置...
    where sysmon64.exe >nul 2>&1
    if %errorLevel% equ 0 (
        sysmon64.exe -c sysmon_config.xml
        echo [完成] Sysmon 配置已更新
    ) else (
        echo [警告] 找不到 sysmon64.exe，请手动更新配置
        echo 运行: sysmon64.exe -c sysmon_config.xml
    )
) else (
    echo [警告] 未检测到 Sysmon
    echo.
    echo 请按照以下步骤安装 Sysmon:
    echo 1. 下载 Sysmon: https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon
    echo 2. 解压到任意目录
    echo 3. 以管理员身份运行: sysmon64.exe -accepteula -i sysmon_config.xml
    echo.
)

echo.
echo [4/4] 运行测试...
python test.py
if %errorLevel% neq 0 (
    echo [警告] 测试未通过，请检查安装
)

echo.
echo ========================================
echo 安装完成！
echo ========================================
echo.
echo 后续步骤:
echo 1. 如果 Sysmon 未安装，请手动安装
echo 2. 运行示例: python example.py
echo 3. 查看文档: README.md
echo.

pause
