"""
Linux 主机行为监控模块
基于 Auditd 日志和 eBPF 进行深层行为监控
"""

import subprocess
import re
import os
import socket
from datetime import datetime, timezone
from typing import List, Dict, Optional
import logging

logger = logging.getLogger(__name__)


class LinuxMonitor:
    """Linux Auditd/eBPF 事件监控器"""
    
    def __init__(self, config: dict):
        self.config = config
        self.log_file = config.get('auditd', {}).get('log_file', '/var/log/audit/audit.log')
        self.watch_syscalls = config.get('auditd', {}).get('watch_syscalls', [])
        self.last_position = 0
        self.host_ip = self._get_host_ip()
        self.process_cache = {}
        
    def _get_host_ip(self) -> str:
        """获取本机IP地址"""
        try:
            hostname = socket.gethostname()
            return socket.gethostbyname(hostname)
        except Exception as e:
            logger.warning(f"Failed to get host IP: {e}")
            return "127.0.0.1"
    
    def collect_events(self) -> List[Dict]:
        """采集 Auditd 事件"""
        events = []
        
        try:
            # 检查日志文件是否存在
            if not os.path.exists(self.log_file):
                logger.warning(f"Audit log file not found: {self.log_file}")
                return events
            
            with open(self.log_file, 'r') as f:
                # 从上次读取位置继续
                f.seek(self.last_position)
                
                for line in f:
                    try:
                        event = self._parse_audit_log(line.strip())
                        if event:
                            events.append(event)
                    except Exception as e:
                        logger.error(f"Error parsing audit log line: {e}")
                
                # 更新位置
                self.last_position = f.tell()
                
        except Exception as e:
            logger.error(f"Error collecting Linux events: {e}")
        
        return events
    
    def _parse_audit_log(self, line: str) -> Optional[Dict]:
        """解析 Auditd 日志行"""
        if not line or line.startswith('#'):
            return None
        
        # 基本格式: type=SYSCALL msg=audit(timestamp:id): ...
        type_match = re.search(r'type=(\w+)', line)
        if not type_match:
            return None
        
        event_type = type_match.group(1)
        
        # 根据类型分发解析
        if event_type == 'SYSCALL':
            return self._parse_syscall(line)
        elif event_type == 'EXECVE':
            return self._parse_execve(line)
        elif event_type == 'PATH':
            return self._parse_path(line)
        
        return None
    
    def _parse_syscall(self, line: str) -> Optional[Dict]:
        """解析系统调用事件"""
        try:
            # 提取关键字段
            syscall = self._extract_field(line, 'syscall')
            pid = self._extract_field(line, 'pid')
            uid = self._extract_field(line, 'uid')
            exe = self._extract_field(line, 'exe')
            ppid = self._extract_field(line, 'ppid')
            
            if not syscall:
                return None
            
            # 将系统调用号转换为名称
            syscall_name = self._syscall_num_to_name(syscall)
            
            # 根据系统调用类型判断事件类型
            event_type = self._map_syscall_to_event_type(syscall_name)
            
            if not event_type:
                return None
            
            # 构建事件
            base_event = {
                "data_source": "host_behavior",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "host_ip": self.host_ip,
                "event_type": event_type,
                "entities": {
                    "pid": int(pid) if pid else 0,
                    "ppid": int(ppid) if ppid else 0,
                    "uid": int(uid) if uid else 0,
                    "exe": exe or "",
                    "process_name": os.path.basename(exe) if exe else "",
                    "syscall": syscall_name
                },
                "behavior_features": {},
                "description": f"System call {syscall_name} by process {os.path.basename(exe) if exe else 'unknown'}"
            }
            
            # 缓存进程信息
            if pid:
                self.process_cache[int(pid)] = {
                    'exe': exe,
                    'ppid': ppid,
                    'timestamp': datetime.now(timezone.utc).isoformat()
                }
            
            return base_event
            
        except Exception as e:
            logger.error(f"Error parsing syscall: {e}")
            return None
    
    def _parse_execve(self, line: str) -> Optional[Dict]:
        """解析进程执行事件"""
        try:
            # 提取命令行参数
            args = []
            arg_matches = re.findall(r'a\d+="([^"]*)"', line)
            if arg_matches:
                args = arg_matches
            
            # 从audit消息中提取PID
            pid_match = re.search(r'pid=(\d+)', line)
            pid = int(pid_match.group(1)) if pid_match else 0
            
            # 获取父进程信息
            ppid_match = re.search(r'ppid=(\d+)', line)
            ppid = int(ppid_match.group(1)) if ppid_match else 0
            
            command_line = ' '.join(args) if args else ""
            process_name = args[0] if args else ""
            
            # 获取父进程名称
            parent_process = ""
            if ppid in self.process_cache:
                parent_process = os.path.basename(self.process_cache[ppid].get('exe', ''))
            
            return {
                "data_source": "host_behavior",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "host_ip": self.host_ip,
                "event_type": "process_create",
                "action": "execution",
                "entities": {
                    "process_name": os.path.basename(process_name),
                    "process_path": process_name,
                    "pid": pid,
                    "parent_process": parent_process,
                    "parent_pid": ppid,
                    "command_line": command_line
                },
                "behavior_features": {
                    "is_abnormal_parent": False,
                    "has_suspicious_command": self._check_suspicious_linux_command(command_line),
                    "has_memory_injection": False
                },
                "description": f"Process {os.path.basename(process_name)} executed with args: {command_line}"
            }
            
        except Exception as e:
            logger.error(f"Error parsing execve: {e}")
            return None
    
    def _parse_path(self, line: str) -> Optional[Dict]:
        """解析文件路径事件"""
        try:
            # 提取文件路径
            name = self._extract_field(line, 'name')
            nametype = self._extract_field(line, 'nametype')
            
            if not name:
                return None
            
            # 判断操作类型
            if nametype == 'CREATE':
                event_type = 'file_create'
                action = 'write'
            elif nametype == 'DELETE':
                event_type = 'file_delete'
                action = 'delete'
            else:
                event_type = 'file_read'
                action = 'read'
            
            # 获取进程信息（需要从上下文获取）
            pid_match = re.search(r'pid=(\d+)', line)
            pid = int(pid_match.group(1)) if pid_match else 0
            
            process_name = ""
            if pid in self.process_cache:
                process_name = os.path.basename(self.process_cache[pid].get('exe', ''))
            
            return {
                "data_source": "host_behavior",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "host_ip": self.host_ip,
                "event_type": event_type,
                "action": action,
                "entities": {
                    "process_name": process_name,
                    "pid": pid,
                    "file_path": name,
                    "file_name": os.path.basename(name)
                },
                "behavior_features": {
                    "is_sensitive_file": self._check_sensitive_file(name)
                },
                "description": f"File {action} operation: {name}"
            }
            
        except Exception as e:
            logger.error(f"Error parsing path: {e}")
            return None
    
    def collect_proc_events(self) -> List[Dict]:
        """
        通过 /proc 文件系统采集进程信息
        作为 Auditd 的补充，用于获取当前运行进程的完整树
        """
        events = []
        
        try:
            # 遍历 /proc 目录
            for pid_str in os.listdir('/proc'):
                if not pid_str.isdigit():
                    continue
                
                pid = int(pid_str)
                
                try:
                    # 读取进程状态
                    with open(f'/proc/{pid}/status', 'r') as f:
                        status = f.read()
                    
                    # 提取进程名
                    name_match = re.search(r'Name:\s+(.+)', status)
                    name = name_match.group(1) if name_match else ""
                    
                    # 提取父进程PID
                    ppid_match = re.search(r'PPid:\s+(\d+)', status)
                    ppid = int(ppid_match.group(1)) if ppid_match else 0
                    
                    # 读取命令行
                    try:
                        with open(f'/proc/{pid}/cmdline', 'r') as f:
                            cmdline = f.read().replace('\x00', ' ').strip()
                    except:
                        cmdline = ""
                    
                    # 读取可执行文件路径
                    try:
                        exe = os.readlink(f'/proc/{pid}/exe')
                    except:
                        exe = ""
                    
                    # 构建进程事件（仅用于初始快照）
                    event = {
                        "data_source": "host_behavior",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "host_ip": self.host_ip,
                        "event_type": "process_snapshot",
                        "action": "snapshot",
                        "entities": {
                            "process_name": name,
                            "process_path": exe,
                            "pid": pid,
                            "parent_pid": ppid,
                            "command_line": cmdline
                        },
                        "behavior_features": {},
                        "description": f"Process snapshot: {name} (PID: {pid})"
                    }
                    
                    events.append(event)
                    
                except Exception as e:
                    # 跳过无权限访问的进程
                    continue
                    
        except Exception as e:
            logger.error(f"Error collecting proc events: {e}")
        
        return events
    
    # ===== 辅助方法 =====
    
    def _extract_field(self, line: str, field: str) -> Optional[str]:
        """从 audit 日志行中提取字段"""
        pattern = rf'{field}=([^\s]+)'
        match = re.search(pattern, line)
        if match:
            value = match.group(1)
            # 移除引号
            return value.strip('"')
        return None
    
    def _syscall_num_to_name(self, syscall_num: str) -> str:
        """将系统调用号转换为名称（简化版，实际应使用完整映射表）"""
        syscall_map = {
            '2': 'open',
            '3': 'close',
            '42': 'connect',
            '56': 'clone',
            '57': 'fork',
            '59': 'execve',
            '87': 'unlink',
            '257': 'openat',
            '263': 'unlinkat'
        }
        return syscall_map.get(syscall_num, f'syscall_{syscall_num}')
    
    def _map_syscall_to_event_type(self, syscall_name: str) -> Optional[str]:
        """将系统调用映射到事件类型"""
        mapping = {
            'execve': 'process_create',
            'fork': 'process_create',
            'clone': 'process_create',
            'open': 'file_read',
            'openat': 'file_read',
            'unlink': 'file_delete',
            'unlinkat': 'file_delete',
            'connect': 'network_connection'
        }
        return mapping.get(syscall_name)
    
    def _check_suspicious_linux_command(self, command_line: str) -> bool:
        """检查 Linux 命令是否可疑"""
        if not command_line:
            return False
        
        suspicious_patterns = self.config.get('detection', {}).get('suspicious_commands', [])
        command_lower = command_line.lower()
        
        for pattern in suspicious_patterns:
            if pattern.lower() in command_lower:
                return True
        
        # 额外检测反弹shell模式
        shell_patterns = [
            r'/dev/tcp/',
            r'bash -i',
            r'sh -i',
            r'nc.*-e',
            r'ncat.*-e',
            r'python.*socket',
            r'perl.*socket'
        ]
        
        for pattern in shell_patterns:
            if re.search(pattern, command_lower):
                return True
        
        return False
    
    def _check_sensitive_file(self, file_path: str) -> bool:
        """检查是否为敏感文件"""
        sensitive_files = self.config.get('detection', {}).get('sensitive_files', [])
        file_lower = file_path.lower()
        
        for pattern in sensitive_files:
            pattern_lower = pattern.lower()
            if '*' in pattern_lower:
                # 简单通配符匹配
                regex_pattern = pattern_lower.replace('*', '.*')
                if re.search(regex_pattern, file_lower):
                    return True
            elif pattern_lower in file_lower:
                return True
        
        return False
    
    def setup_audit_rules(self):
        """
        配置 Auditd 规则
        需要 root 权限
        """
        rules = [
            # 监控进程执行
            "-a always,exit -F arch=b64 -S execve -k process_execution",
            # 监控文件操作
            "-a always,exit -F arch=b64 -S open,openat,unlink,unlinkat -k file_operations",
            # 监控网络连接
            "-a always,exit -F arch=b64 -S connect -k network_connection",
            # 监控敏感文件
            "-w /etc/shadow -p rwa -k sensitive_file_access",
            "-w /etc/passwd -p rwa -k sensitive_file_access",
            "-w /root/.ssh -p rwa -k ssh_access"
        ]
        
        try:
            for rule in rules:
                subprocess.run(['auditctl'] + rule.split(), check=True, capture_output=True)
            logger.info("Audit rules configured successfully")
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to configure audit rules: {e}")
        except FileNotFoundError:
            logger.error("auditctl command not found. Please install auditd.")
