"""
主机行为采集器 - 统一接口
负责协调 Windows 和 Linux 监控器，提供统一的数据采集接口
"""

import platform
import yaml
import os
import logging
import time
from typing import List, Dict, Optional
from queue import Queue
from threading import Thread, Event

from .windows_monitor import WindowsMonitor
from .linux_monitor import LinuxMonitor
from .parser import DataParser, ProcessTreeBuilder
from .detector import BehaviorDetector

logger = logging.getLogger(__name__)


class HostBehaviorCollector:
    """主机行为采集器 - 主入口"""
    
    def __init__(self, config_path: Optional[str] = None):
        """
        初始化采集器
        
        Args:
            config_path: 配置文件路径，如果为None则使用默认配置
        """
        self.config = self._load_config(config_path)
        self.platform = platform.system().lower()
        self.running = False
        self.stop_event = Event()
        
        # 初始化组件
        self.monitor = self._init_monitor()
        self.parser = DataParser(self.config)
        self.detector = BehaviorDetector(self.config)
        self.process_tree = ProcessTreeBuilder()
        
        # 事件队列
        self.event_queue = Queue(maxsize=self.config.get('common', {}).get('max_queue_size', 10000))
        
        logger.info(f"HostBehaviorCollector initialized on {self.platform}")
    
    def _load_config(self, config_path: Optional[str]) -> dict:
        """加载配置文件"""
        if config_path is None:
            # 使用默认配置文件
            config_path = os.path.join(os.path.dirname(__file__), 'config.yaml')
        
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                config = yaml.safe_load(f)
            logger.info(f"Config loaded from {config_path}")
            return config
        except Exception as e:
            logger.error(f"Failed to load config: {e}")
            # 返回最小配置
            return {
                'common': {'collection_interval': 1, 'max_queue_size': 10000},
                'windows': {'enabled': True},
                'linux': {'enabled': True}
            }
    
    def _init_monitor(self):
        """根据操作系统初始化相应的监控器"""
        if self.platform == 'windows':
            if not self.config.get('windows', {}).get('enabled', True):
                raise RuntimeError("Windows monitoring is disabled in config")
            return WindowsMonitor(self.config.get('windows', {}))
        
        elif self.platform == 'linux':
            if not self.config.get('linux', {}).get('enabled', True):
                raise RuntimeError("Linux monitoring is disabled in config")
            return LinuxMonitor(self.config.get('linux', {}))
        
        else:
            raise RuntimeError(f"Unsupported platform: {self.platform}")
    
    def start(self):
        """启动采集器"""
        if self.running:
            logger.warning("Collector is already running")
            return
        
        self.running = True
        self.stop_event.clear()
        
        # 启动采集线程
        self.collection_thread = Thread(target=self._collection_loop, daemon=True)
        self.collection_thread.start()
        
        logger.info("HostBehaviorCollector started")
    
    def stop(self):
        """停止采集器"""
        if not self.running:
            return
        
        logger.info("Stopping HostBehaviorCollector...")
        self.running = False
        self.stop_event.set()
        
        if hasattr(self, 'collection_thread'):
            self.collection_thread.join(timeout=5)
        
        logger.info("HostBehaviorCollector stopped")
    
    def _collection_loop(self):
        """采集循环（在后台线程中运行）"""
        interval = self.config.get('common', {}).get('collection_interval', 1)
        
        while self.running and not self.stop_event.is_set():
            try:
                # 采集原始事件
                raw_events = self.monitor.collect_events()
                
                # 处理每个事件
                for event in raw_events:
                    try:
                        # 1. 规范化数据
                        normalized_event = self.parser.normalize_event(event)
                        if not normalized_event:
                            continue
                        
                        # 2. 更新进程树
                        if normalized_event.get('event_type') == 'process_create':
                            self.process_tree.add_process(normalized_event)
                        elif normalized_event.get('event_type') == 'process_terminate':
                            pid = normalized_event.get('entities', {}).get('pid')
                            if pid:
                                self.process_tree.remove_process(pid)
                        
                        # 3. 异常检测
                        analyzed_event = self.detector.analyze_event(normalized_event)
                        
                        # 4. 放入队列
                        if not self.event_queue.full():
                            self.event_queue.put(analyzed_event)
                        else:
                            logger.warning("Event queue is full, dropping event")
                        
                    except Exception as e:
                        logger.error(f"Error processing event: {e}")
                
                # 等待下一次采集
                time.sleep(interval)
                
            except Exception as e:
                logger.error(f"Error in collection loop: {e}")
                time.sleep(interval)
    
    def get_events(self, max_count: int = 100, timeout: float = 1.0) -> List[Dict]:
        """
        获取采集到的事件（符合接口规范）
        
        Args:
            max_count: 最多获取的事件数量
            timeout: 超时时间（秒）
        
        Returns:
            事件列表，符合数据接口规范
        """
        events = []
        
        start_time = time.time()
        while len(events) < max_count:
            if time.time() - start_time > timeout:
                break
            
            try:
                event = self.event_queue.get(timeout=0.1)
                events.append(event)
            except:
                break
        
        return events
    
    def get_single_collection(self) -> List[Dict]:
        """
        执行一次性采集（不启动后台线程）
        适合用于定时任务或按需采集场景
        
        Returns:
            事件列表，符合数据接口规范
        """
        try:
            # 采集原始事件
            raw_events = self.monitor.collect_events()
            
            # 处理事件
            processed_events = []
            for event in raw_events:
                # 1. 规范化
                normalized_event = self.parser.normalize_event(event)
                if not normalized_event:
                    continue
                
                # 2. 更新进程树
                if normalized_event.get('event_type') == 'process_create':
                    self.process_tree.add_process(normalized_event)
                elif normalized_event.get('event_type') == 'process_terminate':
                    pid = normalized_event.get('entities', {}).get('pid')
                    if pid:
                        self.process_tree.remove_process(pid)
                
                # 3. 异常检测
                analyzed_event = self.detector.analyze_event(normalized_event)
                
                processed_events.append(analyzed_event)
            
            return processed_events
            
        except Exception as e:
            logger.error(f"Error in single collection: {e}")
            return []
    
    def get_process_tree(self) -> Dict:
        """
        获取当前的进程树
        
        Returns:
            进程树结构，用于可视化
        """
        return self.process_tree.export_tree()
    
    def get_process_chain(self, pid: int) -> List[Dict]:
        """
        获取指定进程的调用链
        
        Args:
            pid: 进程ID
        
        Returns:
            进程链列表（从根到当前进程）
        """
        return self.process_tree.get_process_chain(pid)
    
    def get_statistics(self) -> Dict:
        """
        获取采集统计信息
        
        Returns:
            统计信息字典
        """
        return {
            'platform': self.platform,
            'running': self.running,
            'queue_size': self.event_queue.qsize(),
            'queue_max_size': self.event_queue.maxsize,
            'process_count': len(self.process_tree.processes),
        }
    
    def __enter__(self):
        """上下文管理器入口"""
        self.start()
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """上下文管理器退出"""
        self.stop()


def collect_host_behavior(config_path: Optional[str] = None) -> List[Dict]:
    """
    便捷函数：执行一次性采集
    
    Args:
        config_path: 配置文件路径
    
    Returns:
        事件列表，符合数据接口规范的 list 类型
    """
    collector = HostBehaviorCollector(config_path)
    return collector.get_single_collection()
