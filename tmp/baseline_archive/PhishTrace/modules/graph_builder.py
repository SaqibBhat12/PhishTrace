from __future__ import annotations
import networkx as nx


def build_graph(url_result: dict, domain: dict, redirects: dict, webpage: dict) -> dict:
    graph=nx.DiGraph()
    original=url_result.get("normalized_url") or url_result.get("original_url") or "submitted URL"
    graph.add_node(original,kind="url",label=original[:90])

    def add_node(node_id,kind,label):
        if not graph.has_node(node_id): graph.add_node(node_id,kind=kind,label=label)

    def add_edge(source,target,relation):
        if source==target: return
        if graph.has_edge(source,target):
            existing=graph[source][target].get("relation","").split(" · ")
            if relation not in existing: graph[source][target]["relation"]=" · ".join(existing+[relation])
        else: graph.add_edge(source,target,relation=relation)

    host=url_result.get("hostname")
    if host:
        add_node(host,"domain",host)
        add_edge(original,host,"belongs to")
    for ip in domain.get("resolved_ips",[]):
        add_node(ip,"ip",ip)
        add_edge(host or original,ip,"resolves to")

    current=original
    for hop in redirects.get("redirects",[]):
        destination=hop.get("destination_url")
        if not destination: continue
        outcome=hop.get("outcome")
        add_node(destination,"url",destination[:90])
        if outcome=="followed":
            add_edge(current,destination,f"HTTP {hop.get('status_code')} redirect")
            current=destination
        elif outcome=="loop": add_edge(current,destination,"redirect loop")
        elif outcome=="limit_reached": add_edge(current,destination,"redirect not followed: limit reached")
        elif outcome=="unavailable": add_edge(current,destination,"redirect destination validation unavailable")
        else: add_edge(current,destination,"blocked redirect")

    page=webpage.get("page_url")
    page_node=None
    if page:
        page_node="page:"+page
        label="Page: "+(webpage.get("title") or page)[:75]
        add_node(page_node,"page",label)
        add_edge(current,page_node,"inspected page")

    for index,form in enumerate(webpage.get("forms",[]),1):
        action=form.get("action") or "unavailable"
        form_id=f"form:{index}:{action}"
        add_node(form_id,"form",f"Form #{index} ({str(form.get('method','get')).upper()})")
        add_edge(page_node or current,form_id,"contains form")
        if form.get("external_action") is True:
            add_node(action,"external",action[:80])
            add_edge(form_id,action,"submits to")
        elif form.get("action_available") is False:
            unavailable_id=f"unknown-form-target:{index}"
            add_node(unavailable_id,"unknown","Unparseable form destination")
            add_edge(form_id,unavailable_id,"destination unavailable")

    for script in webpage.get("scripts",[]):
        target=script.get("url")
        if not target: continue
        add_node(target,"script",target[:85])
        add_edge(page_node or current,target,"loads script")

    for resource in webpage.get("resources",[]):
        target=resource.get("url")
        if not target or not resource.get("external"): continue
        add_node(target,"external",target[:85])
        add_edge(page_node or current,target,f"loads {resource.get('type','resource')}")

    nodes=[{"id":node_id,"kind":details.get("kind","item"),"label":details.get("label",str(node_id))} for node_id,details in graph.nodes(data=True)]
    edges=[{"source":source,"target":target,"relation":details.get("relation","")} for source,target,details in graph.edges(data=True)]
    return {"nodes":nodes,"edges":edges,"node_count":len(nodes),"edge_count":len(edges)}
