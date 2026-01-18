import win32evtlog
import win32evtlogutil
import win32security
import win32con
import json
from .utils import normalize_timestamp, generate_session_id

def get_windows_logs(server='localhost', log_type='Security'):
    """Reads Windows Security Event Logs (4624, 4625)."""
    events_list = []
    
    try:
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        hand = win32evtlog.OpenEventLog(server, log_type)
        
        while True:
            objs = win32evtlog.ReadEventLog(hand, flags, 0)
            if not objs:
                break
            
            for event in objs:
                if event.EventID in [4624, 4625]:
                    data = event.StringInserts
                    if not data:
                        continue
                    
                    # 4624/4625 field mapping (heuristic for standard Windows events)
                    # Index 5: TargetUserName
                    # Index 18: IpAddress
                    user = "unknown"
                    ip = "unknown"
                    
                    try:
                        # Defensive coding for different OS versions
                        if len(data) > 5:
                            user = data[5]
                        if len(data) > 18:
                            ip = data[18]
                    except:
                        pass

                    evt_type = "login_success" if event.EventID == 4624 else "login_failed"
                    
                    # TimeGenerated is a pywin32 time object (pywintypes.Time)
                    # Converting to string first often works best for dateutil
                    timestamp = str(event.TimeGenerated)
                    norm_ts = normalize_timestamp(timestamp)
                    
                    session_id = generate_session_id(user, ip, norm_ts)

                    log_entry = {
                        "data_source": "host_log",
                        "timestamp": norm_ts,
                        "host_ip": "127.0.0.1", # In a real agent, this would be dynamic
                        "event_type": evt_type,
                        "raw_id": str(event.EventID),
                        "entities": {
                            "user": user,
                            "src_ip": ip,
                            "session_id": session_id
                        },
                        "description": f"User {user} {evt_type.replace('_', ' ')} from {ip}"
                    }
                    events_list.append(log_entry)
                    
                    if len(events_list) >= 50: # Limit result size for demo
                        break
            if len(events_list) >= 50:
                break
                
        win32evtlog.CloseEventLog(hand)
    except Exception as e:
        print(f"Error accessing Windows logs: {e}")
        
    return events_list
