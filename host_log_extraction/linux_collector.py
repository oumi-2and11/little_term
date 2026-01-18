import re
import platform
import os
import datetime
from .utils import normalize_timestamp, generate_session_id

# Regex patterns for common auth.log lines
SSH_LOGIN_PATTERN = re.compile(r'Accepted (password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port')
SSH_FAIL_PATTERN = re.compile(r'Failed (password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port')

def get_linux_logs(log_path='/var/log/auth.log'):
    """Parses Linux auth.log for ssh logins."""
    events = []
    
    if platform.system() == 'Windows':
        # On Windows, we can't read /var/log/auth.log naturally.
        # Returning empty or could be mocked if files existed.
        return []

    if not os.path.exists(log_path):
        return []

    try:
        with open(log_path, 'r') as f:
            # Read last 100 lines
            lines = f.readlines()[-100:]
            
            for line in lines:
                evt_type = None
                match = None
                
                if "Accepted" in line:
                    match = SSH_LOGIN_PATTERN.search(line)
                    evt_type = "login_success"
                elif "Failed" in line:
                    match = SSH_FAIL_PATTERN.search(line)
                    evt_type = "login_failed"
                
                if match:
                    data = match.groupdict()
                    user = data.get('user')
                    ip = data.get('ip')
                    
                    # Timestamp extraction
                    # Log format example: "Oct 27 10:00:01"
                    parts = line.split()
                    if len(parts) >= 3:
                        raw_ts = " ".join(parts[:3]) 
                        # Append current year
                        current_year = datetime.datetime.now().year
                        raw_ts = f"{current_year} {raw_ts}"
                    else:
                        raw_ts = datetime.datetime.now().isoformat()
                    
                    norm_ts = normalize_timestamp(raw_ts)
                    session_id = generate_session_id(user, ip, norm_ts)
                    
                    log_entry = {
                        "data_source": "host_log",
                        "timestamp": norm_ts,
                        "host_ip": "127.0.0.1", 
                        "event_type": evt_type,
                        "raw_id": "sshd",
                        "entities": {
                            "user": user,
                            "src_ip": ip,
                            "session_id": session_id
                        },
                        "description": f"User {user} {evt_type.replace('_', ' ')} from {ip}"
                    }
                    events.append(log_entry)
    except Exception as e:
        print(f"Error parsing Linux logs: {e}")
        
    return events
