from pathlib import Path
import os
import math

def _bounded_int(name: str, default: int, minimum: int, maximum: int) -> int:
    try: value=int(os.environ.get(name,str(default)))
    except (TypeError,ValueError): value=default
    return max(minimum,min(maximum,value))

def _bounded_float(name: str, default: float, minimum: float, maximum: float) -> float:
    try: value=float(os.environ.get(name,str(default)))
    except (TypeError,ValueError): value=default
    if not math.isfinite(value): value=default
    return max(minimum,min(maximum,value))

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "database"
REPORT_DIR = BASE_DIR / "reports"
SCREENSHOT_DIR = BASE_DIR / "screenshots"
DATABASE_PATH = Path(os.environ.get("PHISHTRACE_DB", DATA_DIR / "phishtrace.sqlite3"))
MAX_REDIRECTS = _bounded_int("PHISHTRACE_MAX_REDIRECTS",5,0,20)
CONNECT_TIMEOUT = _bounded_float("PHISHTRACE_CONNECT_TIMEOUT",4.0,0.1,30.0)
READ_TIMEOUT = _bounded_float("PHISHTRACE_READ_TIMEOUT",6.0,0.1,60.0)
MAX_RESPONSE_BYTES = _bounded_int("PHISHTRACE_MAX_RESPONSE_BYTES",1_000_000,1_024,10_000_000)
MAX_CONCURRENT_ANALYSES = _bounded_int("PHISHTRACE_MAX_CONCURRENT_ANALYSES",2,1,16)
MAX_HTML_TEXT_CHARS = _bounded_int("PHISHTRACE_MAX_HTML_TEXT_CHARS",20_000,100,100_000)
SUSPICIOUS_THRESHOLD = _bounded_int("PHISHTRACE_SUSPICIOUS_THRESHOLD",20,1,98)
HIGH_RISK_THRESHOLD = max(SUSPICIOUS_THRESHOLD+1,_bounded_int("PHISHTRACE_HIGH_RISK_THRESHOLD",60,2,100))
RISK_CATEGORIES = ((0,SUSPICIOUS_THRESHOLD-1,"LOW RISK"),(SUSPICIOUS_THRESHOLD,HIGH_RISK_THRESHOLD-1,"SUSPICIOUS"),(HIGH_RISK_THRESHOLD,100,"HIGH RISK"))
SECRET_KEY = os.environ.get("PHISHTRACE_SECRET_KEY", "local-development-only-change-me")
