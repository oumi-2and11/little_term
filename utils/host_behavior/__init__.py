"""
主机行为监控模块 (Host Behavior Monitoring)
负责采集和分析主机层面的系统调用、进程行为、文件操作、注册表修改等深层行为

快速使用:
    from utils.host_behavior import HostBehaviorCollector
    
    # 方式1：一次性采集
    collector = HostBehaviorCollector()
    events = collector.get_single_collection()
    
    # 方式2：持续监控
    with HostBehaviorCollector() as collector:
        events = collector.get_events(max_count=100)

核心功能:
    - Windows Sysmon 事件监控
    - Linux Auditd 日志解析
    - 进程树构建与分析
    - 无文件攻击检测
    - 进程注入检测
    - ATT&CK 框架映射
"""

from .collector import HostBehaviorCollector, collect_host_behavior
from .windows_monitor import WindowsMonitor
from .linux_monitor import LinuxMonitor
from .parser import DataParser, ProcessTreeBuilder
from .detector import BehaviorDetector

__all__ = [
    'HostBehaviorCollector',
    'collect_host_behavior',
    'WindowsMonitor',
    'LinuxMonitor',
    'DataParser',
    'ProcessTreeBuilder',
    'BehaviorDetector'
]

__version__ = '1.0.0'
__author__ = '成员3 - 主机行为开发'
__description__ = '主机行为深层监控与异常检测模块'
