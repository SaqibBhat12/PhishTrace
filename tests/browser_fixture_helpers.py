from modules.webpage_analyzer import analyze_html

def rendered_fixture(html: bytes, url: str):
    page=analyze_html(html,url)
    forms=[{**item,"inputs":[{**field,"credential_related":field.get("type") in {"email","password"}} for field in item.get("inputs",[])]} for item in page.get("forms",[])]
    scripts=[{**item,"resource_type":"script"} for item in page.get("scripts",[])]
    links=page.get("links",[])
    return {"collector":"playwright_chromium","status":"completed","observed_at":"2026-11-19T00:00:00+00:00",
        "inspection_mode":"controlled rendered fixture","page_url":url,"title":page.get("title",""),"meta_description":"","text":page.get("text",""),
        "forms":forms,"password_field_count":page.get("password_field_count",0),"email_field_count":sum(1 for f in forms for i in f["inputs"] if i.get("type")=="email"),
        "credential_field_count":sum(1 for f in forms for i in f["inputs"] if i.get("credential_related")),
        "external_form_count":sum(1 for f in forms if f.get("external_action")),"external_link_count":sum(1 for i in links if i.get("external")),
        "scripts":scripts,"stylesheets":[],"images":[],"iframes":[],"links":links,"external_domains":[],"relationships":[],
        "suspicious_terms":[],"requests":[],"request_count":1,"bytes_collected":len(html),"blocked_requests":0,"errors":[],"evidence":[],"limitations":[]}
