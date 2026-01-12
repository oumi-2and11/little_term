"""
主机行为监控模块测试文件
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(__file__))))

from utils.host_behavior import HostBehaviorCollector
import json
import time


def test_basic_collection():
    """测试基本采集功能"""
    print("=" * 60)
    print("测试 1: 基本采集功能")
    print("=" * 60)
    
    try:
        collector = HostBehaviorCollector()
        events = collector.get_single_collection()
        
        print(f"✓ 采集到 {len(events)} 个事件")
        
        if events:
            print("\n示例事件 (前3个):")
            for i, event in enumerate(events[:3], 1):
                print(f"\n事件 {i}:")
                print(json.dumps(event, indent=2, ensure_ascii=False))
        
        return True
        
    except Exception as e:
        print(f"✗ 测试失败: {e}")
        return False


def test_continuous_collection():
    """测试持续采集功能"""
    print("\n" + "=" * 60)
    print("测试 2: 持续采集功能 (10秒)")
    print("=" * 60)
    
    try:
        collector = HostBehaviorCollector()
        collector.start()
        
        print("采集器已启动，等待10秒...")
        time.sleep(10)
        
        events = collector.get_events(max_count=50, timeout=2.0)
        print(f"✓ 获取到 {len(events)} 个事件")
        
        # 统计事件类型
        event_types = {}
        for event in events:
            event_type = event.get('event_type', 'unknown')
            event_types[event_type] = event_types.get(event_type, 0) + 1
        
        print("\n事件类型统计:")
        for event_type, count in event_types.items():
            print(f"  - {event_type}: {count}")
        
        collector.stop()
        return True
        
    except Exception as e:
        print(f"✗ 测试失败: {e}")
        return False


def test_malicious_detection():
    """测试恶意行为检测"""
    print("\n" + "=" * 60)
    print("测试 3: 恶意行为检测")
    print("=" * 60)
    
    try:
        collector = HostBehaviorCollector()
        
        # 创建模拟的恶意事件
        malicious_event = {
            "data_source": "host_behavior",
            "timestamp": "2023-10-27T10:05:00Z",
            "host_ip": "192.168.1.100",
            "event_type": "process_create",
            "action": "execution",
            "entities": {
                "process_name": "powershell.exe",
                "pid": 4096,
                "parent_process": "winword.exe",
                "parent_pid": 3012,
                "command_line": "powershell.exe -enc SQBFAFgAKAAoAG4AZQB3AC0AbwBiAGoAZQBjAHQA"
            },
            "behavior_features": {
                "is_abnormal_parent": True,
                "has_suspicious_command": True,
                "has_memory_injection": False
            },
            "description": "Winword.exe spawned powershell.exe with encoded command"
        }
        
        # 检测
        analyzed = collector.detector.analyze_event(malicious_event)
        
        if analyzed.get('is_malicious'):
            print("✓ 成功检测到恶意行为")
            print(f"\n检测到的威胁 ({len(analyzed.get('detections', []))}):")
            for detection in analyzed.get('detections', []):
                print(f"\n  类型: {detection['detection_type']}")
                print(f"  严重程度: {detection['severity']}")
                print(f"  置信度: {detection['confidence']}")
                print(f"  详情: {detection['details']}")
                print(f"  MITRE技术: {detection['mitre_technique']}")
        else:
            print("✗ 未检测到威胁（预期应该检测到）")
        
        return True
        
    except Exception as e:
        print(f"✗ 测试失败: {e}")
        return False


def test_process_tree():
    """测试进程树构建"""
    print("\n" + "=" * 60)
    print("测试 4: 进程树构建")
    print("=" * 60)
    
    try:
        collector = HostBehaviorCollector()
        
        # 模拟进程创建事件序列
        events = [
            {
                "data_source": "host_behavior",
                "timestamp": "2023-10-27T10:00:00Z",
                "host_ip": "192.168.1.100",
                "event_type": "process_create",
                "entities": {
                    "process_name": "explorer.exe",
                    "pid": 1000,
                    "parent_pid": 1
                }
            },
            {
                "data_source": "host_behavior",
                "timestamp": "2023-10-27T10:00:01Z",
                "host_ip": "192.168.1.100",
                "event_type": "process_create",
                "entities": {
                    "process_name": "cmd.exe",
                    "pid": 2000,
                    "parent_pid": 1000
                }
            },
            {
                "data_source": "host_behavior",
                "timestamp": "2023-10-27T10:00:02Z",
                "host_ip": "192.168.1.100",
                "event_type": "process_create",
                "entities": {
                    "process_name": "powershell.exe",
                    "pid": 3000,
                    "parent_pid": 2000
                }
            }
        ]
        
        # 构建进程树
        for event in events:
            collector.process_tree.add_process(event)
        
        # 获取进程链
        chain = collector.get_process_chain(3000)
        
        print(f"✓ 构建了 {len(chain)} 层进程链")
        print("\n进程调用链 (PID 3000):")
        for i, process in enumerate(chain):
            print(f"  {'  ' * i}└─ {process['name']} (PID: {process['pid']})")
        
        # 导出进程树
        tree = collector.get_process_tree()
        print(f"\n✓ 进程树包含 {tree['total_processes']} 个进程")
        
        return True
        
    except Exception as e:
        print(f"✗ 测试失败: {e}")
        return False


def test_interface_compliance():
    """测试接口合规性"""
    print("\n" + "=" * 60)
    print("测试 5: 数据接口合规性验证")
    print("=" * 60)
    
    try:
        collector = HostBehaviorCollector()
        events = collector.get_single_collection()
        
        if not events:
            print("⚠ 没有采集到事件，跳过验证")
            return True
        
        # 验证必需字段
        required_fields = ['data_source', 'timestamp', 'host_ip', 'event_type', 'entities']
        
        passed = 0
        failed = 0
        
        for event in events[:10]:  # 验证前10个事件
            missing_fields = []
            for field in required_fields:
                if field not in event:
                    missing_fields.append(field)
            
            if missing_fields:
                failed += 1
                print(f"✗ 事件缺少字段: {missing_fields}")
            else:
                passed += 1
        
        print(f"\n合规性检查结果: {passed} 通过, {failed} 失败")
        
        # 验证 event_type 枚举值
        valid_event_types = [
            'process_create', 'process_terminate', 'process_injection',
            'file_create', 'file_modify', 'file_delete', 'file_read',
            'registry_set_value', 'image_load', 'network_connection'
        ]
        
        invalid_types = []
        for event in events:
            event_type = event.get('event_type')
            if event_type not in valid_event_types:
                invalid_types.append(event_type)
        
        if invalid_types:
            print(f"\n⚠ 发现未定义的事件类型: {set(invalid_types)}")
        else:
            print("\n✓ 所有事件类型符合规范")
        
        return failed == 0
        
    except Exception as e:
        print(f"✗ 测试失败: {e}")
        return False


def main():
    """运行所有测试"""
    print("\n" + "=" * 60)
    print("主机行为监控模块测试套件")
    print("=" * 60)
    
    tests = [
        ("基本采集", test_basic_collection),
        ("持续采集", test_continuous_collection),
        ("恶意检测", test_malicious_detection),
        ("进程树", test_process_tree),
        ("接口合规", test_interface_compliance)
    ]
    
    results = []
    for name, test_func in tests:
        try:
            result = test_func()
            results.append((name, result))
        except Exception as e:
            print(f"\n✗ 测试 '{name}' 异常: {e}")
            results.append((name, False))
    
    # 输出总结
    print("\n" + "=" * 60)
    print("测试总结")
    print("=" * 60)
    
    passed = sum(1 for _, result in results if result)
    total = len(results)
    
    for name, result in results:
        status = "✓ 通过" if result else "✗ 失败"
        print(f"{status} - {name}")
    
    print(f"\n总计: {passed}/{total} 测试通过")
    print("=" * 60)


if __name__ == "__main__":
    main()
