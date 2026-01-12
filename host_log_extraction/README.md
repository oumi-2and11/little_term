# 主机日志提取模块 (Host Log Extraction)

此模块用于采集和规范化 Windows 和 Linux 系统的安全日志（主要是登录和会话信息）。它是“组员2”分工的核心实现部分。

## 功能特性
*   **Windows**: 自动采集 Event ID 4624 (登录成功) 和 4625 (登录失败)。
*   **Linux**: 解析 `/var/log/auth.log` 中的 SSH 登录事件 (支持 `Accepted` 和 `Failed` 关键字)。
*   **标准化输出**: 所有日志均转化为统一的 JSON 格式，包含 UTC 时间戳和会话 ID。

## 环境依赖
*   Python 3.10+
*   依赖库: `pywin32`, `watchdog`, `python-dateutil`

## 快速开始

### 1. 环境配置
```bash
conda create -n host_log_env python=3.10 -y
conda activate host_log_env
pip install pywin32 watchdog python-dateutil
```

### 2. 运行代码
确保你位于 `host_log_extraction` 的父目录（即 `小学期` 目录）：
```bash
python -m host_log_extraction.main
```

## 输出示例
程序会在终端打印如下 JSON 数据：
```json
[
    {
        "data_source": "host_log",
        "timestamp": "2026-01-12T06:30:00+00:00",
        "host_ip": "127.0.0.1",
        "event_type": "login_success",
        "raw_id": "4624",
        "entities": {
            "user": "Admin",
            "src_ip": "192.168.1.100",
            "session_id": "8f4b..."
        },
        "description": "User Admin login success from 192.168.1.100"
    }
]
```

## 文件说明
*   `main.py`: 程序主入口，自动判断当前操作系统并调用对应采集器。
*   `windows_collector.py`: Windows 日志采集实现 (基于 `pywin32`)。
*   `linux_collector.py`: Linux 日志文件解析实现。
*   `utils.py`: 通用工具函数 (时间处理、ID生成)。
