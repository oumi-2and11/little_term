# 主机行为监控模块 - 快速入门指南

## ⚡ 5分钟快速开始

### 第一步：安装依赖

```bash
# 进入模块目录
cd utils/host_behavior

# 安装 Python 依赖
pip install -r requirements.txt
```

### 第二步：配置系统监控（根据操作系统选择）

#### Windows 系统

1. 下载 Sysmon：https://docs.microsoft.com/en-us/sysinternals/downloads/sysmon
2. 以管理员身份运行 PowerShell
3. 安装 Sysmon：
   ```powershell
   .\sysmon64.exe -accepteula -i sysmon_config.xml
   ```

#### Linux 系统

```bash
# 安装 auditd
sudo apt-get install auditd

# 启动服务
sudo systemctl start auditd
sudo systemctl enable auditd
```

### 第三步：运行示例程序

```bash
# 运行示例
python example.py

# 或运行测试
python test.py
```

### 第四步：在代码中使用

```python
from utils.host_behavior import HostBehaviorCollector

# 创建采集器
collector = HostBehaviorCollector()

# 采集事件
events = collector.get_single_collection()

# 查看结果
print(f"采集到 {len(events)} 个事件")
for event in events:
    print(f"- {event['event_type']}: {event['description']}")
```

## 🎯 常见使用场景

### 场景1：定时采集（每分钟）

```python
import time
from utils.host_behavior import HostBehaviorCollector

collector = HostBehaviorCollector()

while True:
    events = collector.get_single_collection()
    print(f"采集到 {len(events)} 个事件")
    
    # 处理事件...
    
    time.sleep(60)  # 等待1分钟
```

### 场景2：实时监控

```python
from utils.host_behavior import HostBehaviorCollector

with HostBehaviorCollector() as collector:
    while True:
        events = collector.get_events(max_count=50, timeout=1.0)
        
        for event in events:
            if event.get('is_malicious'):
                print(f"⚠️ 威胁检测: {event['description']}")
```

### 场景3：导出到文件

```python
import json
from utils.host_behavior import collect_host_behavior

# 使用便捷函数
events = collect_host_behavior()

# 导出
with open('events.json', 'w') as f:
    json.dump(events, f, indent=2)
```

### 场景4：发送到后端

```python
import requests
from utils.host_behavior import HostBehaviorCollector

collector = HostBehaviorCollector()
events = collector.get_single_collection()

# 发送到 Logstash/Elasticsearch
for event in events:
    requests.post('http://localhost:9200/events/_doc', json=event)
```

## 📋 检查清单

安装前确认：
- [ ] Python 3.7+
- [ ] Windows 需要管理员权限
- [ ] Linux 需要 root 权限或 audit 日志可读权限

安装后验证：
- [ ] 运行 `python test.py` 通过
- [ ] 能采集到事件（events 列表不为空）
- [ ] 检测功能正常（能识别可疑行为）

## ❓ 常见问题

**Q: Windows 上提示 "Failed to open event log"**
- A: 请使用管理员权限运行，或检查 Sysmon 是否已安装

**Q: Linux 上无法读取 audit.log**
- A: 使用 sudo 运行，或配置日志文件权限：`sudo chmod 644 /var/log/audit/audit.log`

**Q: 采集不到事件**
- A: 确认监控服务正在运行（Windows: Sysmon服务，Linux: auditd服务）

**Q: 如何查看更详细的日志**
- A: 在代码中启用调试日志：
  ```python
  import logging
  logging.basicConfig(level=logging.DEBUG)
  ```

## 🔗 更多资源

- [完整文档](README.md)
- [项目总览](PROJECT_OVERVIEW.md)
- [测试套件](test.py)
- [示例代码](example.py)

## 💡 提示

1. 首次运行可能需要几秒钟初始化
2. 持续监控会消耗系统资源，建议在测试环境先验证
3. 生产环境建议调整配置文件中的过滤规则
4. 定期清理进程缓存以避免内存占用过高

---

**准备好了？开始使用吧！** 🚀

如有问题，请查看 [README.md](README.md) 或联系开发团队。
