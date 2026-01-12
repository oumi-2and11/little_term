#!/usr/bin/env python3
"""
主机行为监控 - 示例运行脚本
演示如何使用主机行为监控模块
"""

import sys
import os
import time
import json
from datetime import datetime

# 添加项目路径
sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(__file__))))

from utils.host_behavior import HostBehaviorCollector


def example_1_single_collection():
    """示例1：一次性采集"""
    print("=" * 70)
    print("示例 1: 一次性采集")
    print("=" * 70)
    
    # 创建采集器
    collector = HostBehaviorCollector()
    
    # 执行采集
    print("正在采集主机行为数据...")
    events = collector.get_single_collection()
    
    print(f"\n✓ 采集到 {len(events)} 个事件\n")
    
    # 分析事件类型分布
    event_types = {}
    malicious_count = 0
    
    for event in events:
        # 统计事件类型
        event_type = event.get('event_type', 'unknown')
        event_types[event_type] = event_types.get(event_type, 0) + 1
        
        # 统计恶意事件
        if event.get('is_malicious'):
            malicious_count += 1
    
    # 输出统计
    print("事件类型分布:")
    for event_type, count in sorted(event_types.items()):
        print(f"  {event_type}: {count}")
    
    print(f"\n⚠️  检测到 {malicious_count} 个可疑事件")
    
    # 显示前3个事件详情
    if events:
        print("\n" + "-" * 70)
        print("示例事件 (前3个):")
        print("-" * 70)
        for i, event in enumerate(events[:3], 1):
            print(f"\n[事件 {i}]")
            print(json.dumps(event, indent=2, ensure_ascii=False))
    
    return events


def example_2_continuous_monitoring():
    """示例2：持续监控（实时）"""
    print("\n" + "=" * 70)
    print("示例 2: 持续监控 (30秒)")
    print("=" * 70)
    
    collector = HostBehaviorCollector()
    
    # 启动监控
    print("启动后台监控...")
    collector.start()
    
    try:
        start_time = time.time()
        duration = 30  # 监控30秒
        total_events = 0
        malicious_events = []
        
        print(f"监控中... (持续 {duration} 秒)\n")
        
        while time.time() - start_time < duration:
            # 获取最新事件
            events = collector.get_events(max_count=50, timeout=1.0)
            
            if events:
                total_events += len(events)
                
                # 检查恶意事件
                for event in events:
                    if event.get('is_malicious'):
                        malicious_events.append(event)
                        
                        # 实时告警
                        print(f"[{datetime.now().strftime('%H:%M:%S')}] ⚠️  检测到威胁!")
                        print(f"  主机: {event['host_ip']}")
                        print(f"  类型: {event['event_type']}")
                        
                        detections = event.get('detections', [])
                        for detection in detections:
                            print(f"  威胁: {detection['detection_type']} ({detection['severity']})")
                        print()
            
            time.sleep(1)
        
        print("-" * 70)
        print(f"监控完成!")
        print(f"  总事件数: {total_events}")
        print(f"  威胁事件: {len(malicious_events)}")
        print("-" * 70)
        
    finally:
        collector.stop()


def example_3_process_tree_analysis():
    """示例3：进程树分析"""
    print("\n" + "=" * 70)
    print("示例 3: 进程树分析")
    print("=" * 70)
    
    collector = HostBehaviorCollector()
    collector.start()
    
    print("采集进程数据 (10秒)...")
    time.sleep(10)
    
    # 获取进程树
    tree = collector.get_process_tree()
    print(f"\n✓ 当前进程树包含 {tree['total_processes']} 个进程")
    
    # 显示部分进程树
    if tree['roots']:
        print("\n进程树结构 (部分):")
        for root in tree['roots'][:3]:  # 只显示前3个根进程
            print_process_tree(root, indent=0, max_depth=3)
    
    collector.stop()


def print_process_tree(node, indent=0, max_depth=5):
    """递归打印进程树"""
    if indent > max_depth:
        return
    
    prefix = "  " * indent + ("└─ " if indent > 0 else "")
    print(f"{prefix}{node['name']} (PID: {node['pid']})")
    
    for child in node.get('children', [])[:5]:  # 每层最多显示5个子进程
        print_process_tree(child, indent + 1, max_depth)


def example_4_threat_detection():
    """示例4：威胁检测演示"""
    print("\n" + "=" * 70)
    print("示例 4: 威胁检测演示")
    print("=" * 70)
    
    collector = HostBehaviorCollector()
    
    # 模拟恶意事件进行测试
    test_events = [
        {
            "data_source": "host_behavior",
            "timestamp": datetime.now().isoformat(),
            "host_ip": "192.168.1.100",
            "event_type": "process_create",
            "action": "execution",
            "entities": {
                "process_name": "powershell.exe",
                "pid": 4096,
                "parent_process": "winword.exe",
                "parent_pid": 3012,
                "command_line": "powershell.exe -enc SQBFAFgA..."
            },
            "behavior_features": {},
            "description": "Suspicious PowerShell execution"
        },
        {
            "data_source": "host_behavior",
            "timestamp": datetime.now().isoformat(),
            "host_ip": "192.168.1.100",
            "event_type": "process_injection",
            "action": "injection",
            "entities": {
                "source_process": "malware.exe",
                "source_pid": 5000,
                "target_process": "explorer.exe",
                "target_pid": 1000,
                "injection_method": "CreateRemoteThread"
            },
            "behavior_features": {"has_memory_injection": True},
            "description": "Process injection detected"
        }
    ]
    
    print("测试恶意行为检测引擎...\n")
    
    for i, event in enumerate(test_events, 1):
        print(f"[测试 {i}] {event['description']}")
        
        # 进行检测
        analyzed = collector.detector.analyze_event(event)
        
        if analyzed.get('is_malicious'):
            print("  ✓ 成功检测为恶意行为")
            
            for detection in analyzed.get('detections', []):
                print(f"    - 类型: {detection['detection_type']}")
                print(f"    - 严重程度: {detection['severity']}")
                print(f"    - ATT&CK: {detection['mitre_technique']}")
        else:
            print("  ✗ 未检测到威胁")
        
        print()


def example_5_export_to_file():
    """示例5：导出数据到文件"""
    print("\n" + "=" * 70)
    print("示例 5: 导出数据到文件")
    print("=" * 70)
    
    collector = HostBehaviorCollector()
    
    print("采集数据...")
    events = collector.get_single_collection()
    
    # 导出为 JSON
    output_file = "host_behavior_events.json"
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(events, f, indent=2, ensure_ascii=False)
    
    print(f"✓ 已导出 {len(events)} 个事件到: {output_file}")
    
    # 生成统计报告
    report_file = "host_behavior_report.txt"
    with open(report_file, 'w', encoding='utf-8') as f:
        f.write("=" * 70 + "\n")
        f.write("主机行为监控报告\n")
        f.write("=" * 70 + "\n\n")
        
        f.write(f"生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"事件总数: {len(events)}\n\n")
        
        # 统计事件类型
        event_types = {}
        malicious_count = 0
        
        for event in events:
            event_type = event.get('event_type', 'unknown')
            event_types[event_type] = event_types.get(event_type, 0) + 1
            
            if event.get('is_malicious'):
                malicious_count += 1
        
        f.write("事件类型分布:\n")
        for event_type, count in sorted(event_types.items()):
            f.write(f"  {event_type}: {count}\n")
        
        f.write(f"\n威胁事件: {malicious_count}\n")
    
    print(f"✓ 已生成报告: {report_file}")


def main():
    """主函数"""
    print("\n" + "=" * 70)
    print("主机行为监控模块 - 示例程序")
    print("=" * 70)
    
    examples = [
        ("一次性采集", example_1_single_collection),
        ("持续监控", example_2_continuous_monitoring),
        ("进程树分析", example_3_process_tree_analysis),
        ("威胁检测", example_4_threat_detection),
        ("导出数据", example_5_export_to_file),
    ]
    
    print("\n可用示例:")
    for i, (name, _) in enumerate(examples, 1):
        print(f"  {i}. {name}")
    print("  0. 运行所有示例")
    
    try:
        choice = input("\n请选择示例 (0-5): ").strip()
        
        if choice == "0":
            # 运行所有示例
            for name, func in examples:
                try:
                    func()
                except KeyboardInterrupt:
                    print("\n用户中断")
                    break
                except Exception as e:
                    print(f"\n✗ 示例 '{name}' 出错: {e}")
        elif choice.isdigit() and 1 <= int(choice) <= len(examples):
            # 运行选定示例
            name, func = examples[int(choice) - 1]
            func()
        else:
            print("无效选择")
    
    except KeyboardInterrupt:
        print("\n\n用户中断")
    except Exception as e:
        print(f"\n✗ 错误: {e}")
    
    print("\n" + "=" * 70)
    print("示例程序结束")
    print("=" * 70)


if __name__ == "__main__":
    main()
