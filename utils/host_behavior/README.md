# 主机行为监控模块使用说明

## 📋 目录结构

```
utils/host_behavior/
├── __init__.py              # 模块入口
├── config.yaml              # 配置文件
├── collector.py             # 统一采集器接口
├── windows_monitor.py       # Windows Sysmon 监控
├── linux_monitor.py         # Linux Auditd 监控
├── parser.py                # 数据解析和规范化
├── detector.py              # 异常行为检测引擎
├── test.py                  # 测试文件
└── README.md                # 本文档
```

## 🚀 快速开始

### 1. 环境准备

#### Windows 环境

1. **安装 Sysmon**（必需）
   ```powershell
   # 下载 Sysmon
   # https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon
   
   # 安装 Sysmon（管理员权限）
   sysmon64.exe -accepteula -i
   ```

2. **安装 Python 依赖**
   ```bash
   pip install pywin32 pyyaml
   ```

#### Linux 环境

1. **安装 Auditd**
   ```bash
   # Ubuntu/Debian
   sudo apt-get install auditd
   
   # CentOS/RHEL
   sudo yum install audit
   
   # 启动服务
   sudo systemctl start auditd
   sudo systemctl enable auditd
   ```

2. **安装 Python 依赖**
   ```bash
   pip install pyyaml
   ```

### 2. 基本使用

#### 方式一：一次性采集（推荐用于定时任务）

```python
from utils.host_behavior import HostBehaviorCollector

# 创建采集器
collector = HostBehaviorCollector()

# 执行一次性采集
events = collector.get_single_collection()

# 处理事件
for event in events:
    print(f"事件类型: {event['event_type']}")
    print(f"主机: {event['host_ip']}")
    print(f"时间: {event['timestamp']}")
    
    # 检查是否为恶意事件
    if event.get('is_malicious'):
        print(f"⚠️ 检测到威胁: {event.get('detections')}")
```

#### 方式二：持续采集（用于实时监控）

```python
from utils.host_behavior import HostBehaviorCollector
import time

# 创建采集器
collector = HostBehaviorCollector()

# 启动后台采集
collector.start()

# 持续获取事件
try:
    while True:
        # 获取最近的事件（最多100个，超时1秒）
        events = collector.get_events(max_count=100, timeout=1.0)
        
        # 处理事件
        for event in events:
            process_event(event)
        
        time.sleep(1)
finally:
    # 停止采集
    collector.stop()
```

#### 方式三：使用上下文管理器

```python
from utils.host_behavior import HostBehaviorCollector

# 自动启动和停止
with HostBehaviorCollector() as collector:
    # 等待采集
    time.sleep(10)
    
    # 获取事件
    events = collector.get_events()
    print(f"采集到 {len(events)} 个事件")
```

## 📊 数据接口说明

### 返回数据格式

所有采集函数返回 **`List[Dict]`** 类型，每个事件字典包含以下字段：

```python
{
    "data_source": "host_behavior",
    "timestamp": "2023-10-27T10:05:00Z",  # ISO8601 UTC格式
    "host_ip": "192.168.1.100",
    "event_type": "process_create",        # 事件类型枚举
    "action": "execution",                 # 操作类型
    "entities": {                          # 实体信息（因事件类型而异）
        "process_name": "powershell.exe",
        "pid": 4096,
        "parent_process": "cmd.exe",
        "parent_pid": 3012,
        "command_line": "powershell.exe -enc AAB..."
    },
    "behavior_features": {                 # 行为特征
        "is_abnormal_parent": True,
        "has_suspicious_command": True,
        "has_memory_injection": False
    },
    "description": "Cmd.exe spawned powershell.exe with encoded command",
    
    # 以下字段为检测引擎添加（可选）
    "is_malicious": True,                  # 是否为恶意行为
    "detections": [                        # 检测结果列表
        {
            "detection_type": "fileless_attack",
            "severity": "High",
            "confidence": "High",
            "details": "Fileless PowerShell attack detected",
            "mitre_technique": "T1059.001"
        }
    ],
    "attack_mapping": [                    # ATT&CK映射
        {
            "technique_id": "T1059",
            "tactic": "Execution",
            "confidence": "High"
        }
    ]
}
```

### 支持的事件类型 (event_type)

| 事件类型 | 说明 | ATT&CK映射 |
|---------|------|-----------|
| `process_create` | 进程创建 | T1059 (Execution) |
| `process_terminate` | 进程终止 | - |
| `process_injection` | 进程注入 | T1055 (Process Injection) |
| `file_create` | 文件创建 | T1105 (Ingress Tool Transfer) |
| `file_modify` | 文件修改 | T1070.004 |
| `file_delete` | 文件删除 | T1070.004 |
| `file_read` | 文件读取 | T1005 (Data from Local System) |
| `registry_set_value` | 注册表修改 | T1547 (Boot/Logon Autostart) |
| `image_load` | DLL加载 | T1574 (Hijack Execution Flow) |
| `network_connection` | 网络连接 | T1071 (Application Layer Protocol) |

## ⚙️ 配置说明

编辑 `config.yaml` 自定义监控行为：

### 通用配置

```yaml
common:
  host_ip: "auto"              # 自动获取或手动指定IP
  collection_interval: 1       # 采集间隔（秒）
  max_queue_size: 10000        # 最大事件队列
  enable_cache: true           # 启用进程缓存
```

### Windows 配置

```yaml
windows:
  enabled: true
  sysmon:
    log_name: "Microsoft-Windows-Sysmon/Operational"
    event_ids: [1, 3, 5, 7, 8, 11, 12, 13, 23]  # 监控的事件ID
  detection:
    suspicious_parents:         # 可疑父子进程关系
      - parent: "winword.exe"
        children: ["powershell.exe", "cmd.exe"]
    suspicious_commands:        # 可疑命令关键字
      - "-enc"
      - "IEX"
      - "downloadstring"
```

### Linux 配置

```yaml
linux:
  enabled: true
  auditd:
    log_file: "/var/log/audit/audit.log"
    watch_syscalls: ["execve", "fork", "open", "unlink"]
  detection:
    suspicious_processes: ["nc", "bash -i"]
    sensitive_files: ["/etc/shadow", "/etc/passwd"]
```

## 🔍 高级功能

### 1. 进程树分析

```python
collector = HostBehaviorCollector()

# 获取完整进程树
tree = collector.get_process_tree()
print(f"总进程数: {tree['total_processes']}")

# 获取特定进程的调用链
chain = collector.get_process_chain(pid=4096)
for process in chain:
    print(f"→ {process['name']} (PID: {process['pid']})")
```

### 2. 恶意行为检测

模块自动检测以下威胁：

- ✅ **无文件攻击**：PowerShell编码命令、内存加载
- ✅ **进程注入**：CreateRemoteThread、代码注入
- ✅ **权限提升**：UAC绕过、服务创建、凭据窃取
- ✅ **横向移动**：PsExec、WMI、远程桌面
- ✅ **数据外传**：异常外连、文件上传
- ✅ **权限维持**：注册表启动项、计划任务
- ✅ **防御规避**：日志清除、安全软件禁用

### 3. ATT&CK 映射

事件自动映射到 MITRE ATT&CK 框架：

```python
for event in events:
    if 'attack_mapping' in event:
        for mapping in event['attack_mapping']:
            print(f"战术: {mapping['tactic']}")
            print(f"技术: {mapping['technique_id']}")
```

## 🧪 测试

运行测试套件验证功能：

```bash
cd utils/host_behavior
python test.py
```

测试包括：
1. 基本采集功能
2. 持续采集功能
3. 恶意行为检测
4. 进程树构建
5. 接口合规性验证

## 🔧 故障排除

### Windows 问题

**Q: 提示 "Failed to open event log"**
- 确保 Sysmon 已正确安装并运行
- 使用管理员权限运行程序
- 检查事件查看器中是否有 Sysmon 日志

**Q: 采集不到事件**
- 验证 Sysmon 配置：`sysmon64 -c`
- 检查 Sysmon 服务状态：`sc query Sysmon64`

### Linux 问题

**Q: 权限被拒绝**
- 使用 root 或 sudo 运行
- 确保 audit.log 有读取权限：`sudo chmod 644 /var/log/audit/audit.log`

**Q: 日志文件不存在**
- 检查 auditd 服务：`sudo systemctl status auditd`
- 查看日志路径：`sudo auditctl -l`

## 📝 与团队其他模块对接

### 1. 与日志模块融合

```python
from utils.host_behavior import HostBehaviorCollector
from utils.host_logs import HostLogCollector  # 成员2的模块

behavior_events = HostBehaviorCollector().get_single_collection()
log_events = HostLogCollector().get_single_collection()

# 基于时间戳和主机IP融合
all_events = behavior_events + log_events
all_events.sort(key=lambda x: x['timestamp'])
```

### 2. 发送到后端存储

```python
import requests

events = collector.get_single_collection()

# 发送到 Logstash/Elasticsearch
for event in events:
    requests.post('http://localhost:9200/events/_doc', json=event)
```

### 3. 实时告警

```python
collector = HostBehaviorCollector()
collector.start()

while True:
    events = collector.get_events()
    
    for event in events:
        # 高危事件立即告警
        if event.get('is_malicious'):
            detections = event.get('detections', [])
            for detection in detections:
                if detection['severity'] == 'Critical':
                    send_alert(event)  # 发送告警
```

## 📚 参考资料

- [Sysmon 官方文档](https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Linux Auditd 指南](https://linux-audit.com/configuring-and-auditing-linux-systems-with-audit-daemon/)
- [MITRE ATT&CK 框架](https://attack.mitre.org/)
- [项目数据接口规范](../../项目文档/数据接口与通信协议规范.md)

## 👤 联系方式

- **开发者**: 成员3 - 主机行为开发
- **项目**: 基于主机日志、行为、流量的恶意攻击溯源系统
- **模块**: 主机行为监控 (Host Behavior Monitoring)

---

**注意事项**：
1. ⚠️ Windows 环境必须安装 Sysmon 才能使用
2. ⚠️ Linux 环境需要 root 权限或配置 audit 日志可读
3. ⚠️ 生产环境建议调整 `collection_interval` 以平衡性能和实时性
4. ⚠️ 进程缓存会占用内存，长期运行建议定期清理
