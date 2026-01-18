#!/bin/bash
# Linux 安装脚本 - 主机行为监控模块
# 需要 root 权限运行

echo "========================================"
echo "主机行为监控模块 - Linux 安装程序"
echo "========================================"
echo ""

# 检查 root 权限
if [ "$EUID" -ne 0 ]; then 
    echo "[错误] 需要 root 权限"
    echo "请使用 sudo 运行此脚本: sudo bash install_linux.sh"
    exit 1
fi

echo "[1/5] 安装 Python 依赖..."
pip3 install -r requirements.txt
if [ $? -ne 0 ]; then
    echo "[错误] Python 依赖安装失败"
    exit 1
fi

echo ""
echo "[2/5] 检查 Auditd..."

# 检查 auditd 是否已安装
if command -v auditd &> /dev/null; then
    echo "[提示] Auditd 已安装"
else
    echo "[警告] Auditd 未安装，正在安装..."
    
    # 根据发行版选择包管理器
    if command -v apt-get &> /dev/null; then
        apt-get update
        apt-get install -y auditd
    elif command -v yum &> /dev/null; then
        yum install -y audit
    else
        echo "[错误] 无法识别的包管理器，请手动安装 auditd"
        exit 1
    fi
fi

echo ""
echo "[3/5] 启动 Auditd 服务..."
systemctl start auditd
systemctl enable auditd

if systemctl is-active --quiet auditd; then
    echo "[完成] Auditd 服务已启动"
else
    echo "[错误] Auditd 服务启动失败"
    exit 1
fi

echo ""
echo "[4/5] 配置日志权限..."
chmod 644 /var/log/audit/audit.log
echo "[完成] 日志权限已配置"

echo ""
echo "[5/5] 运行测试..."
python3 test.py
if [ $? -ne 0 ]; then
    echo "[警告] 测试未通过，请检查安装"
fi

echo ""
echo "========================================"
echo "安装完成！"
echo "========================================"
echo ""
echo "后续步骤:"
echo "1. 运行示例: python3 example.py"
echo "2. 查看文档: README.md"
echo ""
