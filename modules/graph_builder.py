from __future__ import annotations

import hashlib
import networkx as nx


def _url_id(value: str) -> str:
    return "url:" + hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:20]


def build_graph(url_result: dict, domain: dict, redirects: dict, webpage: dict, evidence: list[dict] | None = None) -> dict:
    """Build an evidence-backed graph; unsupported entities and relationships are omitted."""
    evidence = [item for item in evidence or [] if isinstance(item, dict) and item.get("id")]
    by_type: dict[str,list[dict]]={}
    for item in evidence:
        by_type.setdefault(str(item.get("evidence_type", "")), []).append(item)
    graph=nx.MultiDiGraph()
    node_lookup: dict[tuple[str,str],str]={}

    def add_node(value,kind,label,evidence_ids,**attributes):
        valid=sorted({str(eid) for eid in evidence_ids if eid})
        if not value or not valid: return None
        key=(kind,str(value))
        node_id=node_lookup.get(key)
        if node_id:
            node=graph.nodes[node_id]
            node["evidence_ids"]=sorted(set(node.get("evidence_ids",[]))|set(valid))
            roles=set(node.get("roles",[])); roles.update(attributes.get("roles",[])); node["roles"]=sorted(roles)
            node.update({k:v for k,v in attributes.items() if k!="roles" and v is not None})
            return node_id
        if kind=="url": node_id=_url_id(str(value))
        elif kind in {"domain","ip"}: node_id=f"{kind}:{value}"
        else: node_id=f"{kind}:{hashlib.sha256(str(value).encode()).hexdigest()[:20]}"
        node_lookup[key]=node_id
        graph.add_node(node_id,kind=kind,label=str(label)[:240],value=str(value),evidence_ids=valid,
                       roles=sorted(set(attributes.pop("roles",[]))),**attributes)
        return node_id

    def add_edge(source,target,relation_type,label,evidence_ids,**attrs):
        if not source or not target or source==target: return
        valid=sorted({str(eid) for eid in evidence_ids if eid})
        if not valid:return
        for _,existing_target,_,existing in graph.out_edges(source,keys=True,data=True):
            if existing_target==target and existing.get("relation_type")==relation_type:
                existing["evidence_ids"]=sorted(set(existing.get("evidence_ids",[]))|set(valid)); return
        graph.add_edge(source,target,relation_type=relation_type,relation=label,target_id=target,evidence_ids=valid,**attrs)

    normalized=str(url_result.get("normalized_url") or "")
    submitted=str(url_result.get("original_url") or normalized)
    submission_evs=[e for e in by_type.get("submitted_url",[]) if e.get("details",{}).get("submitted_url")==submitted]
    url_obs=[e for e in by_type.get("url_observation",[]) if e.get("details",{}).get("normalized_url")==normalized]
    normalized_ids=[e["id"] for e in url_obs]
    submitted_ids=[e["id"] for e in submission_evs] or normalized_ids
    initial=add_node(submitted,"url","Submitted URL",submitted_ids,roles=["initial","submitted"])
    normalized_node=add_node(normalized,"url","Normalized URL",normalized_ids or submitted_ids,roles=["normalized"])
    add_edge(initial,normalized_node,"normalizes-to","normalizes to",submitted_ids or normalized_ids,priority=True)

    hostname=str(url_result.get("hostname") or domain.get("hostname") or "")
    domain_evs=[e for e in evidence if e.get("evidence_type") in {"url_observation","resolved_addresses","dns_observation","tls_certificate"}
                and (e.get("details",{}).get("hostname")==hostname or e.get("details",{}).get("hostname") is None and hostname in str(e.get("finding","")))]
    host_node=add_node(hostname,"domain",hostname,[e["id"] for e in domain_evs] or normalized_ids,roles=["registered-host"])
    add_edge(normalized_node,host_node,"belongs-to","belongs to host",normalized_ids,priority=True)

    resolved=[e for e in by_type.get("resolved_addresses",[]) if e.get("details",{}).get("hostname")==hostname and e.get("collection_status")=="observed"]
    for item in resolved:
        for ip in item.get("details",{}).get("addresses",[]) or []:
            ip_node=add_node(ip,"ip",ip,[item["id"]],roles=["resolved-address"])
            add_edge(host_node,ip_node,"resolves-to","resolves to",[item["id"]])

    tls_items=[e for e in by_type.get("tls_certificate",[]) if e.get("details",{}).get("hostname")==hostname]
    for item in tls_items:
        tls_details=item.get("details",{})
        cert_value="|".join(str(tls_details.get(key) or "") for key in ("subject","issuer","not_before","not_after","verification_status")) or item["id"]
        cert_node=add_node(cert_value,"certificate",f"TLS certificate · {tls_details.get('verification_status','unavailable')}",[item["id"]],status=tls_details.get("verification_status"))
        add_edge(host_node,cert_node,"uses-certificate","uses certificate",[item["id"]])

    url_nodes={normalized:normalized_node,submitted:initial}
    for item in by_type.get("redirect",[]):
        details=item.get("details",{}) or {}
        source=str(details.get("source_url") or ""); destination=str(details.get("destination_url") or "")
        if not source or not destination: continue
        source_node=url_nodes.get(source) or add_node(source,"url",source,[item["id"]],roles=["redirect-source"])
        destination_roles=["redirect-destination"]
        if destination==redirects.get("final_url"): destination_roles.append("final")
        destination_node=url_nodes.get(destination) or add_node(destination,"url",destination,[item["id"]],roles=destination_roles)
        url_nodes[source]=source_node; url_nodes[destination]=destination_node
        outcome=details.get("outcome")
        relation="redirects-to" if outcome=="followed" else "redirect-attempts"
        description=f"HTTP {details.get('status_code') or '?'} {('redirects to' if outcome=='followed' else 'attempts') }"
        hop_node=add_node(item["id"],"redirect_hop",f"Redirect hop · HTTP {details.get('status_code') or '?'} · {outcome or 'unknown'}",[item["id"]],
                          outcome=outcome,status_code=details.get("status_code"),roles=["redirect-hop"])
        add_edge(source_node,hop_node,"observes-redirect","observes redirect hop",[item["id"]],outcome=outcome,status_code=details.get("status_code"),priority=True)
        add_edge(hop_node,destination_node,relation,description,[item["id"]],outcome=outcome,status_code=details.get("status_code"),priority=True)

    final_url=str(redirects.get("final_url") or url_result.get("normalized_url") or "")
    final_evs=[e["id"] for e in evidence if e.get("evidence_type") in {"redirect","browser_request","page_observation","rendered_page"}
               and final_url and final_url in str(e.get("details",{}).values())]
    final_node=url_nodes.get(final_url)
    if final_url and not final_node:
        final_node=add_node(final_url,"url",final_url,final_evs or normalized_ids,roles=["final"])
        url_nodes[final_url]=final_node
    elif final_node:
        graph.nodes[final_node]["roles"]=sorted(set(graph.nodes[final_node].get("roles",[]))|{"final"})

    page_url=str(webpage.get("page_url") or final_url)
    page_evs=[e for e in evidence if e.get("evidence_type") in {"page_observation","rendered_page"}
              and (e.get("details",{}).get("page_url")==page_url or e.get("details",{}).get("page_url")==final_url)]
    page_node=add_node(page_url,"page",f"Webpage · {webpage.get('title') or page_url}",[e["id"] for e in page_evs],title=webpage.get("title"))
    lands_evs=[e["id"] for e in evidence if e.get("evidence_type") in {"page_observation","rendered_page"}]
    add_edge(final_node,page_node,"lands-on","lands on webpage",lands_evs,priority=True)

    form_items=by_type.get("form",[])+by_type.get("rendered_form",[])
    for index,item in enumerate(form_items,1):
        details=item.get("details",{}) or {}; action=str(details.get("action") or "")
        form_node=add_node(item["id"],"form",f"Form · {str(details.get('method','GET')).upper()}",[item["id"]],method=details.get("method"),external=details.get("external_action"))
        add_edge(page_node,form_node,"contains","contains form",[item["id"]])
        if action:
            action_node=add_node(action,"url",action,[item["id"]],roles=["form-destination"],external=details.get("external_action"))
            add_edge(form_node,action_node,"submits-to","submits to",[item["id"]],priority=details.get("external_action") is True)

    resource_items=by_type.get("script",[])+by_type.get("resource",[])+by_type.get("rendered_resource",[])
    resource_items += [e for e in evidence if e.get("evidence_type")=="rendered_resource" and e not in resource_items]
    for item in resource_items:
        details=item.get("details",{}) or {}; target=str(details.get("url") or "")
        if not target: continue
        resource_type=details.get("resource_type") or details.get("type") or "script"
        resource_node=add_node(target,"url",f"{resource_type}: {target}",[item["id"]],roles=["external-resource"] if details.get("external") else ["resource"],resource_type=resource_type,external=details.get("external"))
        add_edge(page_node,resource_node,"loads",f"loads {resource_type}",[item["id"]])

    for item in by_type.get("rendered_link",[]):
        details=item.get("details",{}) or {}; target=str(details.get("url") or "")
        if not target: continue
        target_node=add_node(target,"url",target,[item["id"]],roles=["linked-url"])
        add_edge(page_node,target_node,"links-to","links to",[item["id"]])

    nodes=[]
    for node_id,details in graph.nodes(data=True):
        evidence_ids=sorted(set(details.get("evidence_ids",[])) & {item["id"] for item in evidence})
        if not evidence_ids: continue
        nodes.append({"id":node_id,"kind":details.get("kind","item"),"label":details.get("label",str(node_id)),
                      "value":details.get("value"),"evidence_ids":evidence_ids,"roles":details.get("roles",[]),
                      "attributes":{key:value for key,value in details.items() if key not in {"kind","label","value","evidence_ids","roles"}}})
    node_ids={node["id"] for node in nodes}
    edges=[]
    for source,target,key,details in graph.edges(keys=True,data=True):
        if source not in node_ids or target not in node_ids: continue
        evidence_ids=sorted(set(details.get("evidence_ids",[])) & {item["id"] for item in evidence})
        if not evidence_ids: continue
        edges.append({"id":f"edge:{len(edges)+1}","source":source,"target":target,"relation_type":details["relation_type"],
                      "relation":details["relation"],"evidence_ids":evidence_ids,"priority":bool(details.get("priority")),
                      "outcome":details.get("outcome"),"status_code":details.get("status_code")})
    return {"nodes":nodes,"edges":edges,"node_count":len(nodes),"edge_count":len(edges),
            "initial_node":initial if initial in node_ids else None,"final_node":final_node if final_node in node_ids else None}
