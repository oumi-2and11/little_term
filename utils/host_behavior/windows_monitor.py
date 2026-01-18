"""
Windows 主机行为监控模块
基于 Sysmon 日志进行深层行为监控
"""

import win32evtlog
import win32con
import win32security
import win32api
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import List, Dict, Optional
import logging
import socket
import re

logger = logging.getLogger(__name__)


class WindowsMonitor:
    """Windows Sysmon 事件监控器"""
    
    def __init__(self, config: dict):
        self.config = config
        self.log_name = config.get('sysmon', {}).get('log_name', 'Microsoft-Windows-Sysmon/Operational')
        self.event_ids = config.get('sysmon', {}).get('event_ids', [])
        self.last_record = 0
        self.host_ip = self._get_host_ip()
        self.process_cache = {}  # 进程信息缓存
        
    def _get_host_ip(self) -> str:
        """获取本机IP地址"""
        try:
            hostname = socket.gethostname()
            return socket.gethostbyname(hostname)
        except Exception as e:
            logger.warning(f"Failed to get host IP: {e}")
            return "127.0.0.1"
    
    def collect_events(self) -> List[Dict]:
        """采集 Sysmon 事件"""
        events = []
        
        try:
            # 打开事件日志
            handle = win32evtlog.OpenEventLog(None, self.log_name)
            flags = win32evtlog.EVENTLOG_FORWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            
            while True:
                records = win32evtlog.ReadEventLog(handle, flags, self.last_record)
                if not records:
                    break
                    
                for record in records:
                    # 只处理 Sysmon 事件
                    if record.EventID in self.event_ids:
                        try:
                            event = self._parse_sysmon_event(record)
                            if event:
                                events.append(event)
                        except Exception as e:
                            logger.error(f"Error parsing event {record.EventID}: {e}")
                    
                    self.last_record = record.RecordNumber
            
            win32evtlog.CloseEventLog(handle)
            
        except Exception as e:
            logger.error(f"Error collecting Windows events: {e}")
        
        return events
    
    def _parse_sysmon_event(self, record) -> Optional[Dict]:
        """解析 Sysmon 事件"""
        event_id = record.EventID
        
        try:
            # 解析 XML 数据
            xml_data = record.StringInserts
            if not xml_data:
                return None
            
            # Sysmon 事件类型映射
            event_mapping = {
                1: self._parse_process_create,
                3: self._parse_network_connection,
                5: self._parse_process_terminate,
                7: self._parse_image_load,
                8: self._parse_create_remote_thread,
                11: self._parse_file_create,
                12: self._parse_registry_event,
                13: self._parse_registry_set_value,
                23: self._parse_file_delete,
            }
            
            parser = event_mapping.get(event_id)
            if parser:
                return parser(record, xml_data)
                
        except Exception as e:
            logger.error(f"Error parsing Sysmon event {event_id}: {e}")
        
        return None
    
    def _parse_process_create(self, record, data: List[str]) -> Dict:
        """解析进程创建事件 (EventID 1)"""
        # Sysmon EventID 1 的字段索引
        try:
            process_guid = data[1] if len(data) > 1 else ""
            process_id = int(data[3]) if len(data) > 3 else 0
            image = data[4] if len(data) > 4 else ""
            command_line = data[10] if len(data) > 10 else ""
            parent_process_guid = data[13] if len(data) > 13 else ""
            parent_process_id = int(data[14]) if len(data) > 14 else 0
            parent_image = data[15] if len(data) > 15 else ""
            user = data[11] if len(data) > 11 else ""
            
            # 缓存进程信息
            self.process_cache[process_id] = {
                'image': image,
                'command_line': command_line,
                'parent_id': parent_process_id,
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
            
            return {
                "data_source": "host_behavior",
                "timestamp": datetime.fromtimestamp(record.TimeGenerated.timestamp(), tz=timezone.utc).isoformat(),
                "host_ip": self.host_ip,
                "event_type": "process_create",
                "action": "execution",
                "entities": {
                    "process_name": image.split('\\')[-1],
                    "process_path": image,
                    "pid": process_id,
                    "parent_process": parent_image.split('\\')[-1],
                    "parent_process_path": parent_image,
                    "parent_pid": parent_process_id,
                    "command_line": command_line,
                    "user": user,
                    "process_guid": process_guid
                },
                "behavior_features": {
                    "is_abnormal_parent": self._check_abnormal_parent(parent_image, image),
                    "has_suspicious_command": self._check_suspicious_command(command_line),
                    "has_memory_injection": False
                },
                "description": f"{parent_image.split('\\')[-1]} spawned {image.split('\\')[-1]}"
            }
        except Exception as e:
            logger.error(f"Error parsing process create event: {e}")
            return None
    
    def _parse_network_connection(self, record, data: List[str]) -> Dict:
        """解析网络连接事件 (EventID 3)"""
        try:
            process_id = int(data[3]) if len(data) > 3 else 0
            image = data[4] if len(data) > 4 else ""
            protocol = data[7] if len(data) > 7 else ""
            src_ip = data[9] if len(data) > 9 else ""
            src_port = data[11] if len(data) > 11 else ""
            dst_ip = data[14] if len(data) > 14 else ""
            dst_port = data[16] if len(data) > 16 else ""
            
            return {
                "data_source": "host_behavior",
                "timestamp": datetime.fromtimestamp(record.TimeGenerated.timestamp(), tz=timezone.utc).isoformat(),
                "host_ip": self.host_ip,
                "event_type": "network_connection",
                "action": "network",
                "entities": {
                    "process_name": image.split('\\')[-1],
                    "process_path": image,
                    "pid": process_id,
                    "protocol": protocol,
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port
                },
                "behavior_features": {
                    "is_abnormal_parent": False,
                    "has_memory_injection": False,
                    "is_external_connection": not self._is_private_ip(dst_ip)
                },
                "description": f"Process {image.split('\\')[-1]} connected to {dst_ip}:{dst_port}"
            }
        except Exception as e:
            logger.error(f"Error parsing network connection event: {e}")
            return None
    
    def _parse_process_terminate(self, record, data: List[str]) -> Dict:
        """解析进程终止事件 (EventID 5)"""
        try:
            process_id = int(data[3]) if len(data) > 3 else 0
            image = data[4] if len(data) > 4 else ""
            
            # 从缓存中移除
            if process_id in self.process_cache:
                del self.process_cache[process_id]
            
            return {
                "data_source": "host_behavior",
                "timestamp": datetime.fromtimestamp(record.TimeGenerated.timestamp(), tz=timezone.utc).isoformat(),
                "host_ip": self.host_ip,
                "event_type": "process_terminate",
                "action": "termination",
                "entities": {
                    "process_name": image.split('\\')[-1],
                    "process_path": image,
                    "pid": process_id
                },
                "behavior_features": {},
                "description": f"Process {image.split('\\')[-1]} terminated"
            }
        except Exception as e:
            logger.error(f"Error parsing process terminate event: {e}")
            return None
    
    def _parse_image_load(self, record, data: List[str]) -> Dict:
        """解析 DLL 加载事件 (EventID 7)"""
        try:
            process_id = int(data[3]) if len(data) > 3 else 0
            image = data[4] if len(data) > 4 else ""
            image_loaded = data[5] if len(data) > 5 else ""
            
            return {
                "data_source": "host_behavior",
                "timestamp": datetime.fromtimestamp(record.TimeGenerated.timestamp(), tz=timezone.utc).isoformat(),
                "host_ip": self.host_ip,
                "event_type": "image_load",
                "action": "dll_load",
                "entities": {
                    "process_name": image.split('\\')[-1],
                    "process_path": image,
                    "pid": process_id,
                    "dll_path": image_loaded,
                    "dll_name": image_loaded.split('\\')[-1]
                },
                "behavior_features": {
                    "is_suspicious_dll": self._check_suspicious_dll(image_loaded)
                },
                "description": f"Process {image.split('\\')[-1]} loaded {image_loaded.split('\\')[-1]}"
            }
        except Exception as e:
            logger.error(f"Error parsing image load event: {e}")
            return None
    
    def _parse_create_remote_thread(self, record, data: List[str]) -> Dict:
        """解析远程线程创建事件 (EventID 8) - 进程注入指标"""
        try:
            source_process_id = int(data[3]) if len(data) > 3 else 0
            source_image = data[4] if len(data) > 4 else ""
            target_process_id = int(data[7]) if len(data) > 7 else 0
            target_image = data[8] if len(data) > 8 else ""
            
            return {
                "data_source": "host_behavior",
                "timestamp": datetime.fromtimestamp(record.TimeGenerated.timestamp(), tz=timezone.utc).isoformat(),
                "host_ip": self.host_ip,
                "event_type": "process_injection",
                "action": "injection",
                "entities": {
                    "source_process": source_image.split('\\')[-1],
                    "source_pid": source_process_id,
                    "target_process": target_image.split('\\')[-1],
                    "target_pid": target_process_id,
                    "injection_method": "CreateRemoteThread"
                },
                "behavior_features": {
                    "is_abnormal_parent": False,
                    "has_memory_injection": True,
                    "injection_technique": "T1055"
                },
                "description": f"Process injection detected: {source_image.split('\\')[-1]} -> {target_image.split('\\')[-1]}"
            }
        except Exception as e:
            logger.error(f"Error parsing create remote thread event: {e}")
            return None
    
    def _parse_file_create(self, record, data: List[str]) -> Dict:
        """解析文件创建事件 (EventID 11)"""
        try:
            process_id = int(data[3]) if len(data) > 3 else 0
            image = data[4] if len(data) > 4 else ""
            target_filename = data[5] if len(data) > 5 else ""
            
            return {
                "data_source": "host_behavior",
                "timestamp": datetime.fromtimestamp(record.TimeGenerated.timestamp(), tz=timezone.utc).isoformat(),
                "host_ip": self.host_ip,
                "event_type": "file_create",
                "action": "write",
                "entities": {
                    "process_name": image.split('\\')[-1],
                    "process_path": image,
                    "pid": process_id,
                    "file_path": target_filename,
                    "file_name": target_filename.split('\\')[-1]
                },
                "behavior_features": {
                    "is_sensitive_file": self._check_sensitive_file(target_filename),
                    "is_executable": target_filename.lower().endswith(('.exe', '.dll', '.bat', '.ps1', '.vbs'))
                },
                "description": f"Process {image.split('\\')[-1]} created file {target_filename}"
            }
        except Exception as e:
            logger.error(f"Error parsing file create event: {e}")
            return None
    
    def _parse_registry_event(self, record, data: List[str]) -> Dict:
        """解析注册表事件 (EventID 12)"""
        try:
            process_id = int(data[3]) if len(data) > 3 else 0
            image = data[4] if len(data) > 4 else ""
            target_object = data[6] if len(data) > 6 else ""
            
            return {
                "data_source": "host_behavior",
                "timestamp": datetime.fromtimestamp(record.TimeGenerated.timestamp(), tz=timezone.utc).isoformat(),
                "host_ip": self.host_ip,
                "event_type": "registry_create",
                "action": "registry",
                "entities": {
                    "process_name": image.split('\\')[-1],
                    "pid": process_id,
                    "registry_path": target_object
                },
                "behavior_features": {
                    "is_persistence": self._check_persistence_registry(target_object)
                },
                "description": f"Registry key created: {target_object}"
            }
        except Exception as e:
            logger.error(f"Error parsing registry event: {e}")
            return None
    
    def _parse_registry_set_value(self, record, data: List[str]) -> Dict:
        """解析注册表值设置事件 (EventID 13)"""
        try:
            process_id = int(data[3]) if len(data) > 3 else 0
            image = data[4] if len(data) > 4 else ""
            target_object = data[6] if len(data) > 6 else ""
            details = data[7] if len(data) > 7 else ""
            
            return {
                "data_source": "host_behavior",
                "timestamp": datetime.fromtimestamp(record.TimeGenerated.timestamp(), tz=timezone.utc).isoformat(),
                "host_ip": self.host_ip,
                "event_type": "registry_set_value",
                "action": "registry",
                "entities": {
                    "process_name": image.split('\\')[-1],
                    "pid": process_id,
                    "registry_path": target_object,
                    "registry_value": details
                },
                "behavior_features": {
                    "is_persistence": self._check_persistence_registry(target_object)
                },
                "description": f"Registry value set: {target_object} = {details}"
            }
        except Exception as e:
            logger.error(f"Error parsing registry set value event: {e}")
            return None
    
    def _parse_file_delete(self, record, data: List[str]) -> Dict:
        """解析文件删除事件 (EventID 23)"""
        try:
            process_id = int(data[3]) if len(data) > 3 else 0
            image = data[4] if len(data) > 4 else ""
            target_filename = data[5] if len(data) > 5 else ""
            
            return {
                "data_source": "host_behavior",
                "timestamp": datetime.fromtimestamp(record.TimeGenerated.timestamp(), tz=timezone.utc).isoformat(),
                "host_ip": self.host_ip,
                "event_type": "file_delete",
                "action": "delete",
                "entities": {
                    "process_name": image.split('\\')[-1],
                    "process_path": image,
                    "pid": process_id,
                    "file_path": target_filename,
                    "file_name": target_filename.split('\\')[-1]
                },
                "behavior_features": {
                    "is_sensitive_file": self._check_sensitive_file(target_filename),
                    "is_anti_forensics": "log" in target_filename.lower() or "event" in target_filename.lower()
                },
                "description": f"Process {image.split('\\')[-1]} deleted file {target_filename}"
            }
        except Exception as e:
            logger.error(f"Error parsing file delete event: {e}")
            return None
    
    # ===== 辅助检测方法 =====
    
    def _check_abnormal_parent(self, parent_image: str, child_image: str) -> bool:
        """检查父子进程关系是否异常"""
        parent_name = parent_image.split('\\')[-1].lower()
        child_name = child_image.split('\\')[-1].lower()
        
        suspicious_parents = self.config.get('detection', {}).get('suspicious_parents', [])
        
        for rule in suspicious_parents:
            if rule.get('parent', '').lower() == parent_name:
                if child_name in [c.lower() for c in rule.get('children', [])]:
                    return True
        
        return False
    
    def _check_suspicious_command(self, command_line: str) -> bool:
        """检查命令行是否包含可疑关键字"""
        if not command_line:
            return False
        
        suspicious_keywords = self.config.get('detection', {}).get('suspicious_commands', [])
        command_lower = command_line.lower()
        
        for keyword in suspicious_keywords:
            if keyword.lower() in command_lower:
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
    
    def _check_suspicious_dll(self, dll_path: str) -> bool:
        """检查是否为可疑DLL"""
        # 检查是否从非系统目录加载
        dll_lower = dll_path.lower()
        suspicious_paths = ['temp', 'appdata', 'downloads', 'public']
        
        return any(path in dll_lower for path in suspicious_paths)
    
    def _check_persistence_registry(self, registry_path: str) -> bool:
        """检查是否为权限维持相关的注册表键"""
        persistence_keys = [
            'run', 'runonce', 'startup', 'currentversion\\run',
            'services', 'winlogon', 'userinit', 'shell'
        ]
        
        registry_lower = registry_path.lower()
        return any(key in registry_lower for key in persistence_keys)
    
    def _is_private_ip(self, ip: str) -> bool:
        """检查是否为内网IP"""
        try:
            parts = ip.split('.')
            if len(parts) != 4:
                return False
            
            first_octet = int(parts[0])
            second_octet = int(parts[1])
            
            # 10.0.0.0/8
            if first_octet == 10:
                return True
            # 172.16.0.0/12
            if first_octet == 172 and 16 <= second_octet <= 31:
                return True
            # 192.168.0.0/16
            if first_octet == 192 and second_octet == 168:
                return True
            # 127.0.0.0/8
            if first_octet == 127:
                return True
            
            return False
        except:
            return False
