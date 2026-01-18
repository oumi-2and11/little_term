"""
数据解析和规范化模块
负责将原始事件数据规范化为统一格式，并进行数据增强
"""

from typing import Dict, List, Optional
from datetime import datetime, timezone
import logging

logger = logging.getLogger(__name__)


class DataParser:
    """数据解析器"""
    
    def __init__(self, config: dict):
        self.config = config
        self.attack_mapping = config.get('attack_mapping', {})
    
    def normalize_event(self, event: Dict) -> Dict:
        """
        规范化事件数据
        确保所有事件符合接口规范
        """
        try:
            # 基础字段验证
            required_fields = ['data_source', 'timestamp', 'host_ip', 'event_type', 'entities']
            for field in required_fields:
                if field not in event:
                    logger.warning(f"Missing required field: {field}")
                    return None
            
            # 时间戳规范化（确保为 ISO8601 UTC 格式）
            event['timestamp'] = self._normalize_timestamp(event['timestamp'])
            
            # 添加默认的 action 字段（如果缺失）
            if 'action' not in event:
                event['action'] = self._infer_action_from_event_type(event['event_type'])
            
            # 添加默认的 behavior_features（如果缺失）
            if 'behavior_features' not in event:
                event['behavior_features'] = {}
            
            # 添加默认的 description（如果缺失）
            if 'description' not in event:
                event['description'] = f"{event['event_type']} event on {event['host_ip']}"
            
            # 数据增强：添加 ATT&CK 映射
            event = self._add_attack_mapping(event)
            
            return event
            
        except Exception as e:
            logger.error(f"Error normalizing event: {e}")
            return None
    
    def batch_normalize(self, events: List[Dict]) -> List[Dict]:
        """批量规范化事件"""
        normalized_events = []
        
        for event in events:
            normalized = self.normalize_event(event)
            if normalized:
                normalized_events.append(normalized)
        
        return normalized_events
    
    def _normalize_timestamp(self, timestamp: str) -> str:
        """规范化时间戳为 ISO8601 UTC 格式"""
        try:
            # 如果已经是 ISO 格式且带时区，直接返回
            if 'Z' in timestamp or '+' in timestamp:
                return timestamp
            
            # 尝试解析并转换为 UTC
            dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
            return dt.astimezone(timezone.utc).isoformat()
            
        except Exception as e:
            logger.warning(f"Failed to normalize timestamp {timestamp}: {e}")
            # 返回当前时间作为备选
            return datetime.now(timezone.utc).isoformat()
    
    def _infer_action_from_event_type(self, event_type: str) -> str:
        """根据事件类型推断操作类型"""
        action_mapping = {
            'process_create': 'execution',
            'process_terminate': 'termination',
            'process_injection': 'injection',
            'file_create': 'write',
            'file_modify': 'write',
            'file_delete': 'delete',
            'file_read': 'read',
            'registry_set_value': 'registry',
            'registry_create': 'registry',
            'image_load': 'dll_load',
            'network_connection': 'network'
        }
        
        return action_mapping.get(event_type, 'unknown')
    
    def _add_attack_mapping(self, event: Dict) -> Dict:
        """为事件添加 ATT&CK 框架映射"""
        event_type = event.get('event_type', '')
        entities = event.get('entities', {})
        
        # 遍历 ATT&CK 映射配置
        for technique_id, mapping_config in self.attack_mapping.items():
            # 检查事件类型是否匹配
            if event_type in mapping_config.get('event_types', []):
                # 检查是否包含指标关键字
                indicators = mapping_config.get('indicators', [])
                
                if self._contains_indicators(event, indicators):
                    # 添加 ATT&CK 映射信息
                    if 'attack_mapping' not in event:
                        event['attack_mapping'] = []
                    
                    event['attack_mapping'].append({
                        'technique_id': technique_id,
                        'tactic': self._get_tactic_from_technique(technique_id),
                        'confidence': self._calculate_confidence(event, indicators)
                    })
        
        return event
    
    def _contains_indicators(self, event: Dict, indicators: List[str]) -> bool:
        """检查事件是否包含指标关键字"""
        if not indicators:
            return True
        
        # 将事件转换为字符串进行搜索
        event_str = str(event).lower()
        
        for indicator in indicators:
            if indicator.lower() in event_str:
                return True
        
        return False
    
    def _get_tactic_from_technique(self, technique_id: str) -> str:
        """根据技术ID获取战术名称（简化版）"""
        tactic_mapping = {
            'T1059': 'Execution',
            'T1055': 'Defense Evasion',
            'T1105': 'Command and Control',
            'T1547': 'Persistence',
            'T1070': 'Defense Evasion',
            'T1574': 'Persistence',
            'T1071': 'Command and Control',
            'T1046': 'Discovery',
            'T1005': 'Collection',
            'T1048': 'Exfiltration'
        }
        
        return tactic_mapping.get(technique_id, 'Unknown')
    
    def _calculate_confidence(self, event: Dict, indicators: List[str]) -> str:
        """计算检测置信度"""
        # 简单的置信度计算逻辑
        matched_count = 0
        
        event_str = str(event).lower()
        for indicator in indicators:
            if indicator.lower() in event_str:
                matched_count += 1
        
        if matched_count >= 3:
            return 'High'
        elif matched_count >= 2:
            return 'Medium'
        else:
            return 'Low'


class ProcessTreeBuilder:
    """进程树构建器"""
    
    def __init__(self):
        self.processes = {}  # {pid: {parent_pid, name, timestamp, children[]}}
    
    def add_process(self, event: Dict):
        """添加进程到树中"""
        entities = event.get('entities', {})
        pid = entities.get('pid')
        parent_pid = entities.get('parent_pid') or entities.get('ppid')
        process_name = entities.get('process_name', '')
        timestamp = event.get('timestamp', '')
        
        if not pid:
            return
        
        # 添加或更新进程信息
        self.processes[pid] = {
            'pid': pid,
            'parent_pid': parent_pid,
            'name': process_name,
            'timestamp': timestamp,
            'children': []
        }
        
        # 更新父进程的子进程列表
        if parent_pid and parent_pid in self.processes:
            if pid not in self.processes[parent_pid]['children']:
                self.processes[parent_pid]['children'].append(pid)
    
    def remove_process(self, pid: int):
        """从树中移除进程"""
        if pid in self.processes:
            # 移除父进程中的引用
            parent_pid = self.processes[pid].get('parent_pid')
            if parent_pid and parent_pid in self.processes:
                children = self.processes[parent_pid]['children']
                if pid in children:
                    children.remove(pid)
            
            # 删除进程
            del self.processes[pid]
    
    def get_process_chain(self, pid: int) -> List[Dict]:
        """获取进程的完整调用链（从根到当前进程）"""
        chain = []
        current_pid = pid
        
        # 向上追溯到根进程
        while current_pid and current_pid in self.processes:
            process = self.processes[current_pid]
            chain.insert(0, {
                'pid': current_pid,
                'name': process['name'],
                'timestamp': process['timestamp']
            })
            current_pid = process.get('parent_pid')
        
        return chain
    
    def get_children_recursive(self, pid: int) -> List[int]:
        """递归获取所有子进程"""
        if pid not in self.processes:
            return []
        
        children = []
        direct_children = self.processes[pid]['children']
        
        for child_pid in direct_children:
            children.append(child_pid)
            # 递归获取子进程的子进程
            children.extend(self.get_children_recursive(child_pid))
        
        return children
    
    def export_tree(self) -> Dict:
        """导出完整的进程树（用于可视化）"""
        # 找出所有根进程（没有父进程或父进程不存在的）
        roots = []
        
        for pid, process in self.processes.items():
            parent_pid = process.get('parent_pid')
            if not parent_pid or parent_pid not in self.processes:
                roots.append(self._build_tree_node(pid))
        
        return {
            'roots': roots,
            'total_processes': len(self.processes)
        }
    
    def _build_tree_node(self, pid: int) -> Dict:
        """递归构建树节点"""
        if pid not in self.processes:
            return None
        
        process = self.processes[pid]
        node = {
            'pid': pid,
            'name': process['name'],
            'timestamp': process['timestamp'],
            'children': []
        }
        
        # 递归构建子节点
        for child_pid in process['children']:
            child_node = self._build_tree_node(child_pid)
            if child_node:
                node['children'].append(child_node)
        
        return node
