"""
异常行为检测引擎
实现高级威胁检测，包括无文件攻击、进程注入、横向移动等
"""

import re
import base64
from typing import Dict, List, Optional
import logging

logger = logging.getLogger(__name__)


class BehaviorDetector:
    """行为异常检测器"""
    
    def __init__(self, config: dict):
        self.config = config
        self.detection_rules = self._load_detection_rules()
    
    def _load_detection_rules(self) -> Dict:
        """加载检测规则"""
        return {
            'fileless_attack': self.detect_fileless_attack,
            'process_injection': self.detect_process_injection,
            'privilege_escalation': self.detect_privilege_escalation,
            'lateral_movement': self.detect_lateral_movement,
            'data_exfiltration': self.detect_data_exfiltration,
            'persistence': self.detect_persistence,
            'defense_evasion': self.detect_defense_evasion
        }
    
    def analyze_event(self, event: Dict) -> Dict:
        """
        分析单个事件，检测异常行为
        返回增强后的事件（添加检测结果）
        """
        detections = []
        
        # 遍历所有检测规则
        for detection_name, detector_func in self.detection_rules.items():
            try:
                result = detector_func(event)
                if result:
                    detections.append({
                        'detection_type': detection_name,
                        'severity': result.get('severity', 'Medium'),
                        'confidence': result.get('confidence', 'Medium'),
                        'details': result.get('details', ''),
                        'mitre_technique': result.get('mitre_technique', '')
                    })
            except Exception as e:
                logger.error(f"Error in detector {detection_name}: {e}")
        
        # 添加检测结果到事件
        if detections:
            event['detections'] = detections
            event['is_malicious'] = True
        else:
            event['is_malicious'] = False
        
        return event
    
    def detect_fileless_attack(self, event: Dict) -> Optional[Dict]:
        """
        检测无文件攻击
        特征：PowerShell/CMD 执行编码命令、内存加载、反射加载等
        """
        event_type = event.get('event_type', '')
        entities = event.get('entities', {})
        
        if event_type != 'process_create':
            return None
        
        process_name = entities.get('process_name', '').lower()
        command_line = entities.get('command_line', '')
        
        # 检测 PowerShell 可疑模式
        if 'powershell' in process_name:
            suspicious_patterns = [
                r'-enc(oded)?command',  # 编码命令
                r'-e\s+[A-Za-z0-9+/=]{50,}',  # Base64编码
                r'IEX|Invoke-Expression',  # 执行字符串
                r'downloadstring|downloadfile',  # 下载执行
                r'FromBase64String',  # Base64解码
                r'System\.Reflection\.Assembly',  # 反射加载
                r'System\.Runtime\.InteropServices',  # 调用Windows API
                r'-WindowStyle Hidden',  # 隐藏窗口
                r'-NonInteractive',  # 非交互模式
                r'bypass',  # 绕过执行策略
            ]
            
            for pattern in suspicious_patterns:
                if re.search(pattern, command_line, re.IGNORECASE):
                    return {
                        'severity': 'High',
                        'confidence': 'High',
                        'details': f'Fileless PowerShell attack detected: {pattern}',
                        'mitre_technique': 'T1059.001'  # PowerShell
                    }
        
        # 检测 CMD 可疑模式
        if 'cmd' in process_name:
            suspicious_patterns = [
                r'echo.*\|.*powershell',  # 管道到PowerShell
                r'certutil.*-decode',  # 使用certutil解码
                r'mshta.*http',  # 使用mshta执行远程脚本
                r'regsvr32.*http',  # 使用regsvr32执行远程DLL
                r'rundll32.*javascript:',  # 使用rundll32执行JS
            ]
            
            for pattern in suspicious_patterns:
                if re.search(pattern, command_line, re.IGNORECASE):
                    return {
                        'severity': 'High',
                        'confidence': 'High',
                        'details': f'Fileless CMD attack detected: {pattern}',
                        'mitre_technique': 'T1059.003'  # Windows Command Shell
                    }
        
        return None
    
    def detect_process_injection(self, event: Dict) -> Optional[Dict]:
        """
        检测进程注入
        特征：CreateRemoteThread, WriteProcessMemory, VirtualAllocEx 等
        """
        event_type = event.get('event_type', '')
        entities = event.get('entities', {})
        behavior_features = event.get('behavior_features', {})
        
        # 直接检测进程注入事件
        if event_type == 'process_injection':
            return {
                'severity': 'Critical',
                'confidence': 'High',
                'details': f"Process injection detected: {entities.get('injection_method', 'Unknown')}",
                'mitre_technique': 'T1055'
            }
        
        # 检测异常的内存操作模式
        if behavior_features.get('has_memory_injection'):
            return {
                'severity': 'High',
                'confidence': 'Medium',
                'details': 'Suspicious memory operation detected',
                'mitre_technique': 'T1055'
            }
        
        return None
    
    def detect_privilege_escalation(self, event: Dict) -> Optional[Dict]:
        """
        检测权限提升
        特征：以高权限执行敏感操作、UAC绕过、服务创建等
        """
        event_type = event.get('event_type', '')
        entities = event.get('entities', {})
        
        # 检测服务安装（可能用于权限提升）
        if event_type == 'service_install':
            return {
                'severity': 'High',
                'confidence': 'Medium',
                'details': 'New service installed - potential privilege escalation',
                'mitre_technique': 'T1543.003'
            }
        
        # 检测敏感文件访问（如 SAM、SYSTEM）
        if event_type in ['file_read', 'file_create']:
            file_path = entities.get('file_path', '').lower()
            sensitive_patterns = [
                'sam', 'system', 'security', 'ntds.dit', 'lsass'
            ]
            
            for pattern in sensitive_patterns:
                if pattern in file_path:
                    return {
                        'severity': 'Critical',
                        'confidence': 'High',
                        'details': f'Sensitive file access detected: {file_path}',
                        'mitre_technique': 'T1003'  # Credential Dumping
                    }
        
        # 检测进程创建中的权限提升指标
        if event_type == 'process_create':
            command_line = entities.get('command_line', '').lower()
            privilege_patterns = [
                'runas', 'elevate', 'bypass', 'uac',
                'seimpersonateprivilege', 'sedebugprivilege'
            ]
            
            for pattern in privilege_patterns:
                if pattern in command_line:
                    return {
                        'severity': 'High',
                        'confidence': 'Medium',
                        'details': f'Privilege escalation attempt detected: {pattern}',
                        'mitre_technique': 'T1548'
                    }
        
        return None
    
    def detect_lateral_movement(self, event: Dict) -> Optional[Dict]:
        """
        检测横向移动
        特征：远程执行、远程服务创建、PsExec、WMI 等
        """
        event_type = event.get('event_type', '')
        entities = event.get('entities', {})
        
        if event_type == 'process_create':
            command_line = entities.get('command_line', '').lower()
            process_name = entities.get('process_name', '').lower()
            
            # 检测横向移动工具
            lateral_tools = [
                'psexec', 'wmic', 'winrm', 'winrs',
                'invoke-command', 'enter-pssession',
                'net use', 'net share'
            ]
            
            for tool in lateral_tools:
                if tool in command_line or tool in process_name:
                    return {
                        'severity': 'High',
                        'confidence': 'High',
                        'details': f'Lateral movement tool detected: {tool}',
                        'mitre_technique': 'T1021'
                    }
        
        # 检测远程网络连接到 SMB/RDP/WinRM 端口
        if event_type == 'network_connection':
            dst_port = entities.get('dst_port', '')
            lateral_ports = ['445', '3389', '5985', '5986']  # SMB, RDP, WinRM
            
            if str(dst_port) in lateral_ports:
                return {
                    'severity': 'Medium',
                    'confidence': 'Low',
                    'details': f'Connection to lateral movement port: {dst_port}',
                    'mitre_technique': 'T1021'
                }
        
        return None
    
    def detect_data_exfiltration(self, event: Dict) -> Optional[Dict]:
        """
        检测数据外传
        特征：大量外发流量、连接到外部IP、敏感文件上传等
        """
        event_type = event.get('event_type', '')
        entities = event.get('entities', {})
        behavior_features = event.get('behavior_features', {})
        
        # 检测外部网络连接
        if event_type == 'network_connection':
            if behavior_features.get('is_external_connection'):
                process_name = entities.get('process_name', '').lower()
                
                # 非常规进程发起外连（可疑）
                suspicious_processes = [
                    'cmd.exe', 'powershell.exe', 'rundll32.exe',
                    'regsvr32.exe', 'mshta.exe'
                ]
                
                if any(proc in process_name for proc in suspicious_processes):
                    return {
                        'severity': 'High',
                        'confidence': 'Medium',
                        'details': f'Suspicious external connection by {process_name}',
                        'mitre_technique': 'T1048'
                    }
        
        # 检测文件传输命令
        if event_type == 'process_create':
            command_line = entities.get('command_line', '').lower()
            exfil_patterns = [
                r'scp.*\s+\d+\.\d+\.\d+\.\d+:',  # SCP
                r'ftp.*put',  # FTP上传
                r'curl.*-T|--upload-file',  # Curl上传
                r'wget.*--post-file',  # Wget上传
                r'Invoke-WebRequest.*-Method\s+Post',  # PowerShell上传
            ]
            
            for pattern in exfil_patterns:
                if re.search(pattern, command_line):
                    return {
                        'severity': 'Critical',
                        'confidence': 'High',
                        'details': 'Data exfiltration command detected',
                        'mitre_technique': 'T1048'
                    }
        
        return None
    
    def detect_persistence(self, event: Dict) -> Optional[Dict]:
        """
        检测权限维持
        特征：注册表启动项、计划任务、服务创建、DLL劫持等
        """
        event_type = event.get('event_type', '')
        entities = event.get('entities', {})
        behavior_features = event.get('behavior_features', {})
        
        # 检测注册表权限维持
        if event_type == 'registry_set_value':
            if behavior_features.get('is_persistence'):
                return {
                    'severity': 'High',
                    'confidence': 'High',
                    'details': f"Persistence registry key modified: {entities.get('registry_path', '')}",
                    'mitre_technique': 'T1547.001'
                }
        
        # 检测计划任务创建
        if event_type == 'process_create':
            command_line = entities.get('command_line', '').lower()
            process_name = entities.get('process_name', '').lower()
            
            if 'schtasks' in command_line and '/create' in command_line:
                return {
                    'severity': 'High',
                    'confidence': 'High',
                    'details': 'Scheduled task created for persistence',
                    'mitre_technique': 'T1053.005'
                }
            
            # 检测启动文件夹操作
            if 'startup' in command_line or 'start menu' in command_line:
                return {
                    'severity': 'Medium',
                    'confidence': 'Medium',
                    'details': 'Startup folder modification detected',
                    'mitre_technique': 'T1547.001'
                }
        
        return None
    
    def detect_defense_evasion(self, event: Dict) -> Optional[Dict]:
        """
        检测防御规避
        特征：清除日志、禁用安全工具、混淆、反沙箱等
        """
        event_type = event.get('event_type', '')
        entities = event.get('entities', {})
        
        # 检测日志清除
        if event_type in ['file_delete', 'log_clear']:
            file_path = entities.get('file_path', '').lower()
            if 'log' in file_path or 'event' in file_path:
                return {
                    'severity': 'Critical',
                    'confidence': 'High',
                    'details': 'Log file deletion detected - anti-forensics',
                    'mitre_technique': 'T1070.001'
                }
        
        # 检测安全软件禁用
        if event_type == 'process_create':
            command_line = entities.get('command_line', '').lower()
            
            evasion_patterns = [
                r'set-mppreference.*-disablerealtimemonitoring',  # 禁用Defender
                r'wevtutil.*cl',  # 清除事件日志
                r'Clear-EventLog',  # PowerShell清除日志
                r'taskkill.*av|antivirus|defender',  # 结束安全软件
                r'sc.*stop.*defender|windefend',  # 停止Defender服务
            ]
            
            for pattern in evasion_patterns:
                if re.search(pattern, command_line):
                    return {
                        'severity': 'Critical',
                        'confidence': 'High',
                        'details': f'Defense evasion detected: {pattern}',
                        'mitre_technique': 'T1562.001'
                    }
        
        # 检测时间戳修改（反取证）
        if event_type == 'file_timestamp_modify':
            return {
                'severity': 'Medium',
                'confidence': 'Medium',
                'details': 'File timestamp modification - anti-forensics',
                'mitre_technique': 'T1070.006'
            }
        
        return None


class MemoryAttackDetector:
    """内存攻击专项检测器"""
    
    @staticmethod
    def detect_reflective_loading(command_line: str) -> bool:
        """检测反射加载"""
        patterns = [
            r'System\.Reflection\.Assembly',
            r'\[Reflection\.Assembly\]::Load',
            r'Load\(\[byte\[\]\]',
            r'Invoke-ReflectivePEInjection',
        ]
        
        for pattern in patterns:
            if re.search(pattern, command_line, re.IGNORECASE):
                return True
        
        return False
    
    @staticmethod
    def detect_shellcode_execution(command_line: str) -> bool:
        """检测 Shellcode 执行"""
        patterns = [
            r'VirtualAlloc',
            r'CreateThread',
            r'RtlMoveMemory',
            r'CallWindowProc',
            r'\[System\.Runtime\.InteropServices\.Marshal\]::Copy',
        ]
        
        for pattern in patterns:
            if re.search(pattern, command_line, re.IGNORECASE):
                return True
        
        return False
    
    @staticmethod
    def detect_encoded_payload(command_line: str) -> Optional[str]:
        """检测并尝试解码编码的Payload"""
        # 检测 Base64 编码
        base64_pattern = r'[A-Za-z0-9+/]{50,}={0,2}'
        matches = re.findall(base64_pattern, command_line)
        
        for match in matches:
            try:
                decoded = base64.b64decode(match).decode('utf-8', errors='ignore')
                # 检查解码后的内容是否包含可疑关键字
                suspicious_keywords = [
                    'powershell', 'cmd', 'invoke', 'download',
                    'http', 'tcp', 'socket', 'exec'
                ]
                
                decoded_lower = decoded.lower()
                if any(keyword in decoded_lower for keyword in suspicious_keywords):
                    return decoded
            except:
                continue
        
        return None
