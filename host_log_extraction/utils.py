import datetime
import hashlib
from dateutil import parser
import datetime

def normalize_timestamp(ts_str):
    """Parses timestamp string and returns ISO 8601 format."""
    try:
        if isinstance(ts_str, datetime.datetime):
            dt = ts_str
        else:
            dt = parser.parse(ts_str)
        # Convert to UTC if naïve
        if dt.tzinfo is None:
             dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.isoformat()
    except Exception as e:
        # Fallback to current time if parsing fails
        return datetime.datetime.now(datetime.timezone.utc).isoformat()

def generate_session_id(user, src_ip, timestamp):
    """Generates a reproducible session ID based on trace info."""
    if not user or not src_ip:
        return "unknown_session"
        
    # TraceID = User_Account + Source_IP + Login_Time 
    # Using a hash for compactness
    raw = f"{user}|{src_ip}|{timestamp}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]
