from __future__ import annotations
import ipaddress
from urllib.parse import urljoin, urlsplit
from bs4 import BeautifulSoup
from config import MAX_HTML_TEXT_CHARS, MAX_RESPONSE_BYTES
from modules.registered_domain import registered_domain
from modules.url_analyzer import _host_to_ascii


def _host(url: str) -> str:
    try:
        host=urlsplit(url).hostname or ""
        if not host: return ""
        try: ipaddress.ip_address(host); return host.lower().rstrip(".")
        except ValueError: return _host_to_ascii(host)
    except (ValueError,UnicodeError):
        return ""


def _is_external_host(target_host: str, page_host: str) -> bool:
    if not target_host or not page_host:
        return False
    target_domain = registered_domain(target_host)
    page_domain = registered_domain(page_host)
    if target_domain and page_domain:
        return target_domain != page_domain
    return target_host != page_host


def _valid_http_target(base: str, raw: str, element: str, attribute: str, errors: list[dict]) -> str | None:
    try:
        target=urljoin(base,raw.strip())
        parts=urlsplit(target)
        if parts.scheme.lower() not in {"http","https"} or not parts.hostname:
            return None
        # Accessing .port validates malformed, out-of-range and non-numeric ports.
        _=parts.port
        _=_host_to_ascii(parts.hostname)
        return target
    except (ValueError,UnicodeError) as exc:
        if len(errors)<100:
            errors.append({"element":element,"attribute":attribute,"error":f"{type(exc).__name__}: {str(exc)[:180]}"})
        return None


def analyze_html(html: bytes | str, page_url: str, truncated: bool = False) -> dict:
    input_truncated=False
    if isinstance(html,bytes):
        raw=html[:MAX_RESPONSE_BYTES]
        input_truncated=len(html)>len(raw)
        text=raw.decode("utf-8",errors="replace")
    else:
        text=html or ""
        if len(text)>MAX_RESPONSE_BYTES:
            text=text[:MAX_RESPONSE_BYTES]; input_truncated=True
    parse_errors=[]
    soup=BeautifulSoup(text,"html.parser")
    title=soup.title.get_text(" ",strip=True) if soup.title else ""
    all_scripts=soup.find_all("script",src=True)
    scripts_truncated=len(all_scripts)>200
    script_sources=[tag.get("src","") for tag in all_scripts[:200]]
    for el in soup(["script","style","noscript","template"]): el.decompose()
    complete_text=" ".join(soup.stripped_strings)
    text_truncated=len(complete_text)>MAX_HTML_TEXT_CHARS
    page_text=complete_text[:MAX_HTML_TEXT_CHARS]
    page_host=_host(page_url)
    forms=[]
    all_forms=soup.find_all("form")
    forms_truncated=len(all_forms)>100
    for form in all_forms[:100]:
        action_attr=form.get("action") or ""
        action=_valid_http_target(page_url,action_attr,"form","action",parse_errors) if action_attr else page_url
        method=(form.get("method") or "get").lower()
        inputs=[]
        all_fields=form.find_all(["input","button","textarea","select"])
        for field in all_fields[:100]:
            inputs.append({"type":(field.get("type") or field.name).lower(),"name":field.get("name") or "","autocomplete":field.get("autocomplete") or ""})
        target_host=_host(action) if action else ""
        external_action=_is_external_host(target_host,page_host) if action and page_host and target_host else None
        forms.append({"method":method,"action":action or action_attr,"action_available":bool(action),"external_action":external_action,"inputs":inputs,"inputs_truncated":len(all_fields)>100,"password_field":any(x["type"]=="password" for x in inputs)})
    links=[]
    all_links=soup.find_all("a",href=True)
    links_truncated=len(all_links)>500
    for anchor in all_links[:500]:
        target=_valid_http_target(page_url,anchor["href"],"a","href",parse_errors)
        if target:
            links.append({"url":target,"text":anchor.get_text(" ",strip=True)[:200],"external":_is_external_host(_host(target),page_host)})
    scripts=[]
    for src in script_sources:
        target=_valid_http_target(page_url,src,"script","src",parse_errors)
        if target: scripts.append({"url":target,"external":_is_external_host(_host(target),page_host)})
    resources=[]
    resource_candidates=sum(len(soup.find_all(tag)) for tag in ("img","iframe","link","source"))
    resources_truncated=resource_candidates>500
    for tag,attr in (("img","src"),("iframe","src"),("link","href"),("source","src")):
        for el in soup.find_all(tag):
            raw=el.get(attr)
            if raw:
                target=_valid_http_target(page_url,raw,tag,attr,parse_errors)
                if target: resources.append({"type":tag,"url":target,"external":_is_external_host(_host(target),page_host)})
            if len(resources)>=500: break
        if len(resources)>=500: break
    external_forms=sum(1 for form in forms if form.get("external_action") is True)
    return {"page_url":page_url,"title":title[:500],"text":page_text,"forms":forms,
            "password_field_count":sum(1 for f in forms for i in f["inputs"] if i["type"]=="password"),
            "external_form_count":external_forms,"links":links,
            "external_link_count":sum(1 for x in links if x["external"]),"scripts":scripts,
            "external_script_count":sum(1 for x in scripts if x["external"]),"resources":resources,
            "parse_errors":parse_errors,"truncated":bool(truncated or input_truncated),"text_truncated":text_truncated,
            "forms_truncated":forms_truncated,"links_truncated":links_truncated,"scripts_truncated":scripts_truncated,"resources_truncated":resources_truncated,
            "inspection_mode":"static HTML extraction; page JavaScript not executed"}
