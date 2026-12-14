from pathlib import Path
import os
import math
import secrets

def _bounded_int(name: str, default: int, minimum: int, maximum: int) -> int:
    try: value=int(os.environ.get(name,str(default)))
    except (TypeError,ValueError): value=default
    return max(minimum,min(maximum,value))

def _bounded_float(name: str, default: float, minimum: float, maximum: float) -> float:
    try: value=float(os.environ.get(name,str(default)))
    except (TypeError,ValueError): value=default
    if not math.isfinite(value): value=default
    return max(minimum,min(maximum,value))

def _enabled(name: str, default: bool) -> bool:
    value=os.environ.get(name)
    if value is None: return default
    return value.strip().lower() in {"1","true","yes","on"}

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
SECRET_KEY = os.environ.get("PHISHTRACE_SECRET_KEY") or secrets.token_urlsafe(48)
SESSION_COOKIE_SECURE = _enabled("PHISHTRACE_SESSION_COOKIE_SECURE", False)
BROWSER_ENABLED = _enabled("PHISHTRACE_PLAYWRIGHT_ENABLED", True)
BROWSER_CAPTURE_SCREENSHOTS = _enabled("PHISHTRACE_BROWSER_SCREENSHOTS", True)
BROWSER_NAV_TIMEOUT_MS = _bounded_int("PHISHTRACE_BROWSER_NAV_TIMEOUT_MS",10_000,1_000,30_000)
BROWSER_TOTAL_TIMEOUT_MS = _bounded_int("PHISHTRACE_BROWSER_TOTAL_TIMEOUT_MS",15_000,2_000,45_000)
BROWSER_MAX_REQUESTS = _bounded_int("PHISHTRACE_BROWSER_MAX_REQUESTS",60,5,200)
BROWSER_MAX_RESPONSE_BYTES = _bounded_int("PHISHTRACE_BROWSER_MAX_RESPONSE_BYTES",1_000_000,16_384,2_000_000)
BROWSER_MAX_TOTAL_BYTES = _bounded_int("PHISHTRACE_BROWSER_MAX_TOTAL_BYTES",8_000_000,256_000,20_000_000)
BROWSER_MAX_CONCURRENT = _bounded_int("PHISHTRACE_BROWSER_MAX_CONCURRENT",1,1,2)
RDAP_ENABLED = _enabled("PHISHTRACE_RDAP_ENABLED",False)
WHOIS_FALLBACK_ENABLED = _enabled("PHISHTRACE_WHOIS_FALLBACK_ENABLED",False)
VIRUSTOTAL_ENABLED = _enabled("PHISHTRACE_VIRUSTOTAL_ENABLED",False)
URLHAUS_ENABLED = _enabled("PHISHTRACE_URLHAUS_ENABLED",False)
ML_ENABLED = _enabled("PHISHTRACE_ML_ENABLED",True)
