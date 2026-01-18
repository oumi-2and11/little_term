import platform
import json
import sys
import os

# Add local directory to path 
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

def main():
    os_type = platform.system()
    logs = []
    
    if os_type == 'Windows':
        try:
            from .windows_collector import get_windows_logs
            logs = get_windows_logs()
        except ImportError as e:
            # Fallback if running as script vs module
            try:
                from windows_collector import get_windows_logs
                logs = get_windows_logs()
            except ImportError as e2:
                 print(f"Error importing windows collector: {e} | {e2}", file=sys.stderr)
    elif os_type == 'Linux':
        try:
            from .linux_collector import get_linux_logs
            logs = get_linux_logs()
        except ImportError as e:
            try:
                from linux_collector import get_linux_logs
                logs = get_linux_logs()
            except ImportError as e2:
                 print(f"Error importing linux collector: {e} | {e2}", file=sys.stderr)
    else:
        print(f"Unsupported OS: {os_type}", file=sys.stderr)
        
    # Output JSON to stdout as per interface
    print(json.dumps(logs, indent=4, ensure_ascii=False))

if __name__ == "__main__":
    main()
