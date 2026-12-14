import socket
import time
import pytest
from modules import safe_network as sn

def test_rejects_private_loopback_and_reserved_literals():
    for host in ("127.0.0.1","10.0.0.8","169.254.169.254","::1","192.168.1.3"):
        with pytest.raises(sn.UnsafeDestination): sn.validate_public_url("http://"+("["+host+"]" if ":" in host else host)+"/")

def test_hostname_resolution_rejects_mixed_public_private_answers(monkeypatch):
    monkeypatch.setattr(socket,"getaddrinfo",lambda *a,**k:[(socket.AF_INET,socket.SOCK_STREAM,6,"",("8.8.8.8",0)),(socket.AF_INET,socket.SOCK_STREAM,6,"",("127.0.0.1",0))])
    with pytest.raises(sn.UnsafeDestination): sn.resolve_public("safe-looking.example",443)

def test_safe_url_pins_only_public_resolved_addresses(monkeypatch):
    monkeypatch.setattr(socket,"getaddrinfo",lambda *a,**k:[(socket.AF_INET,socket.SOCK_STREAM,6,"",("8.8.8.8",0))])
    host,port,scheme,ips=sn.validate_public_url("https://public.example/path")
    assert (host,port,scheme,ips)==("public.example",443,"https",["8.8.8.8"])

def test_dns_resolution_is_time_bounded(monkeypatch):
    monkeypatch.setattr(socket,"getaddrinfo",lambda *a,**k:(time.sleep(.15) or []))
    with pytest.raises(sn.UnsafeDestination,match="timed out"):
        sn.resolve_public("slow.example",443,timeout=.01)

def test_empty_dns_answer_is_unavailable_not_internal_error(monkeypatch):
    monkeypatch.setattr(socket,"getaddrinfo",lambda *a,**k:[])
    with pytest.raises(sn.DNSResolutionError,match="did not resolve"):
        sn.resolve_public("empty.example",443)

def test_network_boundary_rejects_control_and_overlong_urls_without_resolving():
    with pytest.raises(sn.UnsafeDestination,match="Control characters"):
        sn.validate_public_url("https://example.com/\nprivate")
    with pytest.raises(sn.UnsafeDestination,match="8192"):
        sn.validate_public_url("https://example.com/"+"x"*8192)

def test_direct_fetch_cannot_exceed_configured_body_limit(monkeypatch):
    observed=[]
    monkeypatch.setattr(sn,"_single_request",lambda url,max_bytes:(observed.append(max_bytes) or sn.SafeResponse(url,200,{},b"ok")))
    result=sn.safe_fetch("https://public.example/",max_bytes=10**12)
    assert result.response and observed==[sn.MAX_RESPONSE_BYTES]
    invalid=sn.safe_fetch("https://public.example/",max_redirects="not-an-integer")
    assert invalid.response is None and "invalid" in invalid.error.lower()

def test_ipv6_nat64_private_target_encoding_is_rejected():
    with pytest.raises(sn.UnsafeDestination):
        sn.validate_public_url("http://[64:ff9b::a9fe:a9fe]/")

def test_redirect_to_private_ip_is_blocked(monkeypatch):
    monkeypatch.setattr(socket,"getaddrinfo",lambda *a,**k:[(socket.AF_INET,socket.SOCK_STREAM,6,"",("8.8.8.8",0))])
    def fake_request(url,max_bytes):
        return sn.SafeResponse(url,302,{"location":"http://127.0.0.1/admin"},b"")
    monkeypatch.setattr(sn,"_single_request",fake_request)
    result=sn.safe_fetch("https://public.example/")
    assert result.redirects[0]["outcome"]=="blocked"
    assert "prohibited" in result.redirects[0]["error"]
    assert result.response.status_code==302

def test_redirect_loop_is_detected_and_bounded(monkeypatch):
    monkeypatch.setattr(socket,"getaddrinfo",lambda *a,**k:[(socket.AF_INET,socket.SOCK_STREAM,6,"",("8.8.8.8",0))])
    monkeypatch.setattr(sn,"_single_request",lambda url,max_bytes:sn.SafeResponse(url,302,{"location":url},b""))
    result=sn.safe_fetch("https://public.example/",max_redirects=3)
    assert result.loop_detected
    assert "loop" in result.error.lower()

def test_redirect_limit_stops_following(monkeypatch):
    monkeypatch.setattr(socket,"getaddrinfo",lambda *a,**k:[(socket.AF_INET,socket.SOCK_STREAM,6,"",("8.8.8.8",0))])
    monkeypatch.setattr(sn,"_single_request",lambda url,max_bytes:sn.SafeResponse(url,302,{"location":"/next"+url.split("/next")[-1]+"x"},b""))
    result=sn.safe_fetch("https://public.example/",max_redirects=2)
    assert len(result.redirects)<=3

def test_redirect_limit_does_not_resolve_unfollowed_destination(monkeypatch):
    calls=[]
    monkeypatch.setattr(sn,"validate_public_url",lambda url:(calls.append(url) or ("public.example",443,"https",["8.8.8.8"])))
    def fake_request(url,max_bytes):
        next_path="/one" if url.endswith("/") else "/two" if url.endswith("/one") else "/three"
        return sn.SafeResponse(url,302,{"location":next_path},b"last response")
    monkeypatch.setattr(sn,"_single_request",fake_request)
    result=sn.safe_fetch("https://public.example/",max_redirects=2)
    assert len(calls)==2
    assert result.redirects[-1]["outcome"]=="limit_reached"
    assert result.response and result.response.body==b"last response"

def test_redirect_status_without_location_is_recorded_as_incomplete(monkeypatch):
    monkeypatch.setattr(sn,"_single_request",lambda url,max_bytes:sn.SafeResponse(url,302,{"content-type":"text/html"},b"body"))
    result=sn.safe_fetch("https://public.example/")
    assert result.redirects[0]["status_code"]==302
    assert result.redirects[0]["outcome"]=="missing_location"
    assert result.response and "Location" in result.error
