from __future__ import annotations
import http.client
import ipaddress
import socket
import ssl
import threading
from datetime import datetime,timezone
from urllib.parse import urljoin, urlsplit
from dataclasses import dataclass

from config import CONNECT_TIMEOUT, MAX_REDIRECTS, MAX_RESPONSE_BYTES, READ_TIMEOUT
from modules.url_analyzer import _host_to_ascii

_DNS_WORKERS = threading.BoundedSemaphore(8)
_NAT64_PREFIXES = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))

def _observed_at(): return datetime.now(timezone.utc).isoformat()

class UnsafeDestination(ValueError):
    pass

class DNSResolutionError(UnsafeDestination):
    """The target could not be validated because DNS resolution was unavailable."""
    pass

@dataclass
class SafeResponse:
    url: str
    status_code: int
    headers: dict
    body: bytes
    truncated: bool = False

@dataclass
class SafeFetchResult:
    original_url: str
    final_url: str
    response: SafeResponse | None
    redirects: list[dict]
    error: str | None = None
    loop_detected: bool = False


def resolve_public(hostname: str, port: int, timeout: float = CONNECT_TIMEOUT) -> list[str]:
    """Resolve once, reject the entire answer set if any address is non-public, return pinned IPs."""
    try:
        literal = ipaddress.ip_address(hostname)
        addresses = [str(literal)]
    except ValueError:
        if hostname.lower().rstrip(".") in {"localhost", "metadata.google.internal"} or hostname.lower().endswith((".localhost", ".local", ".internal", ".test", ".home", ".lan")):
            raise UnsafeDestination("Local or reserved hostnames are not allowed.")
        if not _DNS_WORKERS.acquire(timeout=timeout):
            raise DNSResolutionError("DNS resolver capacity is busy; retry later.")
        answer=[]; errors=[]
        def lookup():
            try: answer.append(socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM))
            except BaseException as exc: errors.append(exc)
            finally: _DNS_WORKERS.release()
        worker=threading.Thread(target=lookup,daemon=True,name="phishtrace-dns")
        try: worker.start()
        except Exception:
            _DNS_WORKERS.release(); raise
        worker.join(timeout)
        if worker.is_alive():
            raise DNSResolutionError("DNS resolution timed out.")
        if errors:
            exc=errors[0]
            raise DNSResolutionError(f"DNS resolution failed: {exc}") from exc
        infos=answer[0] if answer else []
        try: addresses = list(dict.fromkeys(item[4][0].split("%", 1)[0] for item in infos))
        except (IndexError,KeyError,TypeError) as exc: raise DNSResolutionError("DNS resolver returned a malformed address set.") from exc
    if not addresses:
        raise DNSResolutionError("Hostname did not resolve to an address.")
    parsed = []
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError as exc:
            raise UnsafeDestination("DNS returned an invalid address.") from exc
        # Transition mechanisms can wrap a forbidden IPv4 target inside a globally-routed IPv6 address.
        transition=ip.version==6 and (ip.ipv4_mapped is not None or ip.sixtofour is not None or ip.teredo is not None or any(ip in net for net in _NAT64_PREFIXES))
        # is_global excludes private, loopback, link-local, reserved, multicast and unspecified ranges.
        if not ip.is_global or transition:
            raise UnsafeDestination(f"Destination resolves to a prohibited non-public IP address ({ip}).")
        parsed.append(str(ip))
    return parsed


def validate_public_url(url: str) -> tuple[str, int, str, list[str]]:
    if not isinstance(url,str) or not url:
        raise UnsafeDestination("A non-empty URL string is required.")
    if len(url)>8192:
        raise UnsafeDestination("URL exceeds the 8192-character network inspection limit.")
    if any(ord(character)<32 or ord(character)==127 for character in url):
        raise UnsafeDestination("Control characters are not allowed in network URLs.")
    try:
        parts = urlsplit(url)
        port = parts.port
        hostname = parts.hostname
    except ValueError as exc:
        raise UnsafeDestination(f"Invalid URL authority: {exc}") from exc
    if parts.scheme.lower() not in {"http", "https"} or not hostname:
        raise UnsafeDestination("Only absolute HTTP and HTTPS URLs with a hostname are allowed.")
    if parts.username is not None or parts.password is not None:
        raise UnsafeDestination("URLs containing user information are not fetched.")
    try:
        hostname = _host_to_ascii(hostname)
    except UnicodeError as exc:
        raise UnsafeDestination("Hostname could not be normalized.") from exc
    if port == 0:
        raise UnsafeDestination("Destination port 0 is not allowed.")
    port = port or (443 if parts.scheme.lower() == "https" else 80)
    addresses = resolve_public(hostname, port)
    return hostname, port, parts.scheme.lower(), addresses

class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self.pinned_ip = pinned_ip
    def connect(self):
        self.sock = socket.create_connection((self.pinned_ip, self.port), self.timeout, self.source_address)

class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self.pinned_ip = pinned_ip
    def connect(self):
        raw = socket.create_connection((self.pinned_ip, self.port), self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def _single_request(url: str, max_bytes: int = MAX_RESPONSE_BYTES) -> SafeResponse:
    host, port, scheme, addresses = validate_public_url(url)
    path_parts = urlsplit(url)
    target = path_parts.path or "/"
    if path_parts.query:
        target += "?" + path_parts.query
    last_error = None
    for address in addresses:
        conn = _PinnedHTTPSConnection(host, port, address, CONNECT_TIMEOUT) if scheme == "https" else _PinnedHTTPConnection(host, port, address, CONNECT_TIMEOUT)
        try:
            host_header=f"[{host}]" if ":" in host else host
            if path_parts.port is not None: host_header+=f":{port}"
            conn.request("GET", target, headers={"Host": host_header, "User-Agent": "PhishTrace/1.0 (forensic analysis; contact local operator)", "Accept": "text/html,application/xhtml+xml,*/*;q=0.2", "Accept-Encoding": "identity", "Connection": "close"})
            if conn.sock:
                conn.sock.settimeout(READ_TIMEOUT)
            response = conn.getresponse()
            body = response.read(max_bytes + 1)
            truncated = len(body) > max_bytes
            if truncated:
                body = body[:max_bytes]
            return SafeResponse(url, response.status, {k.lower(): v for k, v in response.getheaders()}, body, truncated)
        except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError) as exc:
            last_error = exc
        finally:
            conn.close()
    raise OSError(f"Could not connect to any validated public address: {last_error}")

def safe_request(url: str, method: str = "GET", headers: dict | None = None, body: bytes | str | None = None,
                 max_bytes: int = 512_000) -> SafeResponse:
    """One pinned public request for fixed third-party intelligence APIs; redirects are never followed."""
    method=method.upper()
    if method not in {"GET","POST"}:
        raise UnsafeDestination("Only GET and POST are allowed for configured intelligence providers.")
    host,port,scheme,addresses=validate_public_url(url)
    parts=urlsplit(url); target=parts.path or "/"
    if parts.query: target+="?"+parts.query
    supplied={str(k):str(v) for k,v in (headers or {}).items()}
    if any("\r" in k or "\n" in k or "\r" in v or "\n" in v for k,v in supplied.items()):
        raise UnsafeDestination("Invalid line break in outbound request header.")
    forbidden={"host","connection","transfer-encoding","content-length","proxy-authorization"}
    if any(k.lower() in forbidden for k in supplied):
        raise UnsafeDestination("A protected HTTP header cannot be overridden.")
    host_header=f"[{host}]" if ":" in host else host
    if port != (443 if scheme=="https" else 80): host_header+=f":{port}"
    request_headers={"Host":host_header,"User-Agent":"PhishTrace/2.0 intelligence adapter",
                     "Accept":"application/json","Accept-Encoding":"identity","Connection":"close",**supplied}
    last_error=None
    payload=body.encode("utf-8") if isinstance(body,str) else body
    for address in addresses:
        conn=_PinnedHTTPSConnection(host,port,address,CONNECT_TIMEOUT) if scheme=="https" else _PinnedHTTPConnection(host,port,address,CONNECT_TIMEOUT)
        try:
            conn.request(method,target,body=payload,headers=request_headers)
            if conn.sock: conn.sock.settimeout(READ_TIMEOUT)
            response=conn.getresponse(); data=response.read(max(1,min(int(max_bytes),MAX_RESPONSE_BYTES))+1)
            limit=max(1,min(int(max_bytes),MAX_RESPONSE_BYTES)); truncated=len(data)>limit
            return SafeResponse(url,response.status,{k.lower():v for k,v in response.getheaders()},data[:limit],truncated)
        except (OSError,ssl.SSLError,http.client.HTTPException,TimeoutError) as exc:
            last_error=exc
        finally:
            conn.close()
    raise OSError(f"Could not connect to any validated public address: {last_error}")


def safe_fetch(url: str, max_redirects: int = MAX_REDIRECTS, max_bytes: int = MAX_RESPONSE_BYTES) -> SafeFetchResult:
    try:
        max_redirects=max(0,min(int(max_redirects),20))
        max_bytes=max(1,min(int(max_bytes),MAX_RESPONSE_BYTES))
    except (TypeError,ValueError,OverflowError):
        return SafeFetchResult(str(url),str(url),None,[],"Invalid redirect or response byte limit.")
    current = url
    seen = set()
    redirects = []
    followed=0
    while True:
        try:
            current_parts=urlsplit(current)
            current_host=_host_to_ascii(current_parts.hostname or "")
            current_port=current_parts.port or (443 if current_parts.scheme.lower()=="https" else 80)
            loop_key=(current_parts.scheme.lower(),current_host,current_port,current_parts.path or "/",current_parts.query)
        except (ValueError,UnicodeError) as exc:
            return SafeFetchResult(url,current,None,redirects,f"Invalid redirect URL: {exc}")
        if loop_key in seen:
            return SafeFetchResult(url,current,None,redirects,"Redirect loop detected.",True)
        seen.add(loop_key)
        try:
            response = _single_request(current, max_bytes=max_bytes)
        except Exception as exc:
            return SafeFetchResult(url, current, None, redirects, str(exc))
        location = response.headers.get("location")
        if response.status_code in {301, 302, 303, 307, 308} and not location:
            redirects.append({"source_url":current,"status_code":response.status_code,"destination_url":None,"outcome":"missing_location","observed_at":_observed_at(),"error":"Redirect response did not include a Location header."})
            return SafeFetchResult(url,current,response,redirects,"Redirect response omitted its Location header.")
        if response.status_code in {301, 302, 303, 307, 308} and location:
            try:
                destination = urljoin(current, location)
                destination_parts=urlsplit(destination)
                dest_host=_host_to_ascii(destination_parts.hostname or "")
                dest_port=destination_parts.port or (443 if destination_parts.scheme.lower()=="https" else 80)
                destination_key=(destination_parts.scheme.lower(),dest_host,dest_port,destination_parts.path or "/",destination_parts.query)
            except (ValueError,UnicodeError) as exc:
                redirects.append({"source_url":current,"status_code":response.status_code,"destination_url":location,"outcome":"blocked","observed_at":_observed_at(),"error":f"Invalid redirect URL: {exc}"})
                return SafeFetchResult(url,current,response,redirects,f"Redirect destination is invalid: {exc}")
            if destination_key in seen:
                redirects.append({"source_url":current,"status_code":response.status_code,"destination_url":destination,"outcome":"loop","observed_at":_observed_at(),"error":"Destination repeats an already visited URL."})
                return SafeFetchResult(url,current,response,redirects,"Redirect loop detected.",True)
            if followed >= max_redirects:
                redirects.append({"source_url":current,"status_code":response.status_code,"destination_url":destination,"outcome":"limit_reached","observed_at":_observed_at(),"error":f"Redirect limit ({max_redirects}) reached; destination was not followed or resolved."})
                return SafeFetchResult(url,current,response,redirects,f"Redirect limit ({max_redirects}) reached.")
            # Validate before recording/following; the next request also pins a fresh resolution.
            try:
                validate_public_url(destination)
            except DNSResolutionError as exc:
                redirects.append({"source_url":current,"status_code":response.status_code,"destination_url":destination,"outcome":"unavailable","observed_at":_observed_at(),"error":str(exc)})
                return SafeFetchResult(url,current,response,redirects,f"Redirect destination could not be validated: {exc}")
            except UnsafeDestination as exc:
                redirects.append({"source_url": current, "status_code": response.status_code, "destination_url": destination, "outcome": "blocked", "observed_at":_observed_at(), "error": str(exc)})
                return SafeFetchResult(url, current, response, redirects, f"Redirect destination blocked: {exc}")
            redirects.append({"source_url": current, "status_code": response.status_code, "destination_url": destination, "outcome": "followed", "observed_at":_observed_at()})
            followed+=1
            current = destination
            continue
        return SafeFetchResult(url, current, response, redirects)
