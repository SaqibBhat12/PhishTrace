from __future__ import annotations
from datetime import datetime,timezone
from hashlib import sha256
from pathlib import Path
from xml.sax.saxutils import escape
import math
from threading import Lock
from reportlab.lib import colors
from reportlab.lib.pagesizes import landscape,letter
from reportlab.lib.styles import getSampleStyleSheet,ParagraphStyle
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle,Flowable,KeepTogether,PageBreak,Image as PDFImage
from modules.evidence_integrity import verify_integrity_log

_FONT_REGULAR="PTSans"
_FONT_BOLD="PTSans-Bold"
_FONT_CHARS:set[int]=set()
_MISSING_GLYPHS:set[int]=set()
_REPORT_LOCK=Lock()

def _register_fonts():
    global _FONT_CHARS
    if _FONT_REGULAR not in pdfmetrics.getRegisteredFontNames():
        base=Path(__file__).resolve().parents[1]/"assets"/"fonts"
        regular=base/"DejaVuSans.ttf"; bold=base/"DejaVuSans-Bold.ttf"
        if not regular.is_file() or not bold.is_file():
            raise FileNotFoundError("Bundled DejaVu fonts are missing from assets/fonts.")
        pdfmetrics.registerFont(TTFont(_FONT_REGULAR,str(regular)))
        pdfmetrics.registerFont(TTFont(_FONT_BOLD,str(bold)))
    _FONT_CHARS=set(pdfmetrics.getFont(_FONT_REGULAR).face.charWidths)

def _pdf_text(value)->str:
    text=str(value if value is not None else "—")
    result=[]
    for char in text:
        code=ord(char)
        if code in _FONT_CHARS or char in "\n\r\t": result.append(char)
        else:
            _MISSING_GLYPHS.add(code)
            result.append(f"[U+{code:04X}]")
    return "".join(result)

class GraphFlowable(Flowable):
    def __init__(self,graph_data,width=6.6*inch,height=3.5*inch,max_nodes=16):
        super().__init__(); self.graph_data=graph_data if isinstance(graph_data,dict) else {}; self.width=width; self.height=height; self.max_nodes=max_nodes
    def draw(self):
        canvas=self.canv
        all_nodes=self.graph_data.get("nodes",[]); all_edges=self.graph_data.get("edges",[])
        if not isinstance(all_nodes,list): all_nodes=[]
        if not isinstance(all_edges,list): all_edges=[]
        valid=[node for node in all_nodes if isinstance(node,dict) and isinstance(node.get("id"),str)]
        priority_ids={value for edge in all_edges if isinstance(edge,dict) and edge.get("priority") for value in (edge.get("source"),edge.get("target"))}
        nodes=sorted(valid,key=lambda node:(0 if set(node.get("roles",[]))&{"initial","final"} else 1 if node.get("id") in priority_ids else 2,valid.index(node)))[:self.max_nodes]
        if not nodes:
            canvas.setFont("Helvetica-Oblique",9); canvas.drawString(8,self.height/2,"No graph relationships were collected."); return
        count=len(nodes); cx=self.width/2; cy=self.height/2
        positions={node["id"]:(cx+math.cos(2*math.pi*i/count-math.pi/2)*self.width*.38,cy+math.sin(2*math.pi*i/count-math.pi/2)*self.height*.36) for i,node in enumerate(nodes)}
        canvas.setStrokeColor(colors.HexColor("#718096")); canvas.setLineWidth(.7)
        for edge in all_edges:
            if not isinstance(edge,dict) or not isinstance(edge.get("source"),str) or not isinstance(edge.get("target"),str) or edge.get("source") not in positions or edge.get("target") not in positions: continue
            x1,y1=positions[edge["source"]]; x2,y2=positions[edge["target"]]
            canvas.setStrokeColor(colors.HexColor("#D09B28" if edge.get("priority") else "#718096")); canvas.setLineWidth(1.5 if edge.get("priority") else .7); canvas.line(x1,y1,x2,y2); canvas.setFillColor(colors.HexColor("#52627A")); canvas.setFont(_FONT_REGULAR,5.2)
            canvas.drawCentredString((x1+x2)/2,(y1+y2)/2+3,_pdf_text(edge.get("relation",""))[:24])
        palette={"url":"#147D92","domain":"#167D68","ip":"#7159A6","page":"#2C6FBB","form":"#B67617","certificate":"#7652A5","resource":"#607184","external":"#B44750","script":"#607184"}
        for node in nodes:
            x,y=positions[node["id"]]; kind=node.get("kind"); canvas.setFillColor(colors.HexColor(palette.get(kind,"#596579") if isinstance(kind,str) else "#596579")); canvas.setStrokeColor(colors.white); canvas.circle(x,y,6,stroke=1,fill=1)
            canvas.setFillColor(colors.HexColor("#263246")); canvas.setFont(_FONT_REGULAR,5.7)
            canvas.drawCentredString(x,y-15,_pdf_text(node.get("label","" )).replace("\n"," ")[:17])

def _para(value,style):
    text=escape(_pdf_text(value)).replace("\n","<br/>")
    return Paragraph(text,style)

def _table(rows,widths,header=True):
    if header and rows:
        header_style=ParagraphStyle(name="TableHeaderCell",fontName=_FONT_BOLD,fontSize=7,leading=8.5,textColor=colors.HexColor("#172A3A"),wordWrap="CJK")
        rows=[list(row) for row in rows]
        rows[0]=[Paragraph(escape(_pdf_text(cell)).replace("\n","<br/>"),header_style) if isinstance(cell,str) else cell for cell in rows[0]]
    table=Table(rows,colWidths=widths,repeatRows=1 if header else 0,hAlign="LEFT",splitByRow=1)
    commands=[("GRID",(0,0),(-1,-1),.35,colors.HexColor("#CBD5E1")),("VALIGN",(0,0),(-1,-1),"TOP"),("FONTNAME",(0,0),(-1,-1),_FONT_REGULAR),("FONTSIZE",(0,0),(-1,-1),7.5),("LEFTPADDING",(0,0),(-1,-1),5),("RIGHTPADDING",(0,0),(-1,-1),5),("TOPPADDING",(0,0),(-1,-1),4),("BOTTOMPADDING",(0,0),(-1,-1),4)]
    if header: commands += [("BACKGROUND",(0,0),(-1,0),colors.HexColor("#E8EEF5")),("TEXTCOLOR",(0,0),(-1,0),colors.HexColor("#172A3A")),("FONTNAME",(0,0),(-1,0),_FONT_BOLD)]
    table.setStyle(TableStyle(commands)); return table

def _file_sha256(path:Path)->str:
    digest=sha256()
    with path.open("rb") as stream:
        for block in iter(lambda:stream.read(1024*1024),b""): digest.update(block)
    return digest.hexdigest()

def _generate_pdf_unlocked(result:dict,report_dir:str|Path)->dict:
    _register_fonts(); _MISSING_GLYPHS.clear()
    report_dir=Path(report_dir).resolve(); report_dir.mkdir(parents=True,exist_ok=True)
    investigation_id=str(result.get("id","investigation"))
    if Path(investigation_id).name!=investigation_id or any(sep in investigation_id for sep in ("/","\\")):
        raise ValueError("Investigation ID is not a safe report filename.")
    path=report_dir/(investigation_id+".pdf")
    # Do not follow a local symlink when regenerating an artifact.
    if path.is_symlink(): path.unlink()
    sidecar=path.with_suffix(".pdf.sha256")
    if sidecar.is_symlink(): sidecar.unlink()
    styles=getSampleStyleSheet()
    for style_name in ("Normal","BodyText","Title","Heading1","Heading2","Heading3","Italic","Bullet"):
        if style_name in styles: styles[style_name].fontName=_FONT_REGULAR
    for style_name in ("Title","Heading1","Heading2","Heading3"):
        if style_name in styles: styles[style_name].fontName=_FONT_BOLD
    styles.add(ParagraphStyle(name="ReportTitle",parent=styles["Title"],fontName=_FONT_BOLD,fontSize=21,leading=25,textColor=colors.HexColor("#123A4A"),alignment=1,spaceAfter=12))
    styles.add(ParagraphStyle(name="Section",parent=styles["Heading2"],fontName=_FONT_BOLD,fontSize=13,leading=16,textColor=colors.HexColor("#126B78"),spaceBefore=10,spaceAfter=6))
    styles.add(ParagraphStyle(name="Tiny",parent=styles["BodyText"],fontName=_FONT_REGULAR,fontSize=7.5,leading=10,wordWrap="CJK"))
    styles.add(ParagraphStyle(name="Small",parent=styles["BodyText"],fontName=_FONT_REGULAR,fontSize=8.5,leading=11,wordWrap="CJK"))
    story=[Paragraph("PhishTrace Investigation Report",styles["ReportTitle"]),_para("A lightweight forensic analyzer for suspicious URLs",styles["Normal"]),Spacer(1,10)]
    risk=result.get("risk",{}) if isinstance(result.get("risk"),dict) else {}
    score=risk.get("score")
    ml=result.get("ml_assessment",{}) if isinstance(result.get("ml_assessment"),dict) else {}
    ml_summary="Unavailable"
    if ml.get("status")=="completed":
        raw=ml.get("model_score")
        score_text=f"{float(raw):.3f} / 1.000 (uncalibrated)" if isinstance(raw,(int,float)) else "Not returned"
        strongest=ml.get("strongest_match") or {}
        location=("; strongest URL: "+str(strongest.get("role"))) if strongest.get("role") else ""
        ml_summary=f"{ml.get('prediction','unknown')}; strongest raw score {score_text}; decision threshold {ml.get('threshold','unavailable')}; assessed {ml.get('urls_assessed',1)} URL(s){location}; advisory only"
    elif ml.get("explanation"):
        ml_summary=f"{ml.get('status','unavailable')}: {ml.get('explanation')}"
    summary=[("Investigation ID",investigation_id),("Analysis started (UTC)",result.get("created_at")),("Analysis completed (UTC)",result.get("completed_at")),("Collection status",result.get("status")),("Original URL",result.get("original_url")),("Final URL",result.get("final_url") or "Unavailable"),("Assessment outcome",risk.get("category","INCONCLUSIVE")),("Observed heuristic points",(f"{score} / 100" if score is not None else "Unavailable / not scored")),("Final decision permitted", "Yes" if risk.get("decision_allowed") else "No — inconclusive" if risk.get("category")=="INCONCLUSIVE" else "Not recorded (legacy result)" )]
    summary.insert(8,("Random Forest URL advisory",ml_summary))
    rows=[["Field","Observed value"]]+[[_para(key,styles["Small"]),_para(value,styles["Small"])] for key,value in summary]
    story += [_table(rows,[1.55*inch,5.6*inch]),Spacer(1,8),Paragraph("Investigation summary",styles["Section"]),_para(result.get("summary"),styles["BodyText"]),_para("Assessment is heuristic, not a probability or proof. INCONCLUSIVE means core evidence collection did not complete; observed points are not a final verdict.",styles["Italic"]),_para("The final PDF byte digest is retained outside this document in report metadata and verified before download. This avoids a self-referential hash.",styles["Small"]),PageBreak()]
    module_rows=[["Analysis module","Status","Recorded note"]]
    for key,state in (result.get("module_status",{}) or {}).items():
        if isinstance(state,dict): module_rows.append([_para(key,styles["Tiny"]),_para(state.get("status","not recorded"),styles["Tiny"]),_para(state.get("summary",""),styles["Tiny"])])
    if len(module_rows)==1: module_rows.append(["Module status","unavailable","No per-module status was retained."])
    story.append(KeepTogether([Paragraph("Module completion status",styles["Section"]),_table(module_rows,[1.55*inch,1.0*inch,4.6*inch])]))
    url_data=result.get("url_analysis",{}) if isinstance(result.get("url_analysis"),dict) else {}
    url_rows=[["Attribute","Value"],["Normalized",_para(url_data.get("normalized_url"),styles["Small"])],["Scheme / hostname",_para(str(url_data.get("scheme","—"))+" / "+str(url_data.get("hostname","—")),styles["Small"])],["Registered domain (PSL)",_para(str(url_data.get("registered_domain") or "Unavailable")+" / "+str(url_data.get("registered_domain_status","not recorded")),styles["Small"])],["Subdomain count",_para(str(url_data.get("subdomain_count","unavailable")),styles["Small"])],["URL length",_para(str(url_data.get("url_length",0)),styles["Small"])],["Path",_para(url_data.get("path"),styles["Small"])],["Query parameter count",_para(len(url_data.get("query_parameters",[])),styles["Small"])]]
    story += [Paragraph("URL analysis",styles["Section"]),_table(url_rows,[1.55*inch,5.6*inch])]
    domain=result.get("domain_analysis",{}) if isinstance(result.get("domain_analysis"),dict) else {}
    dns_rows=[["Record","Observation outcome / values"]]
    for record_type,values in domain.get("records",{}).items():
        state=domain.get("record_status",{}).get(record_type,{})
        outcome=state.get("status")
        text=", ".join(values) if values else "No records returned; lookup completed." if outcome=="no_data" else f"Unavailable or not recorded ({outcome or 'unknown'}): {state.get('error') or 'no result was available'}"
        dns_rows.append([record_type,_para(text,styles["Tiny"])])
    if len(dns_rows)==1: dns_rows.append(["DNS","No DNS record observations were retained."])
    story += [Paragraph("Domain, DNS and TLS findings",styles["Section"]),_para("Domain: "+str(domain.get("hostname","unavailable")),styles["BodyText"]),_table(dns_rows,[1.0*inch,6.15*inch])]
    tls=domain.get("tls",{}) if isinstance(domain.get("tls"),dict) else {}
    tls_text=f"TLS attempted: {tls.get('attempted',False)}; certificate verified: {tls.get('verified',False)}; subject: {tls.get('subject','unavailable')}; issuer: {tls.get('issuer','unavailable')}; valid from: {tls.get('not_before','unavailable')} to {tls.get('not_after','unavailable')}; error: {tls.get('error','none')}"
    optional=domain.get("optional_observations",{})
    optional_text="; ".join(f"{name}: {item.get('status','unavailable')} ({item.get('error','no value')})" for name,item in optional.items() if isinstance(item,dict))
    story += [_para(tls_text,styles["Small"]),_para("Optional domain intelligence: "+(optional_text or "not recorded"),styles["Small"]),Paragraph("Redirect chain",styles["Section"])]
    redirect_data=result.get("redirect_analysis",{}) if isinstance(result.get("redirect_analysis"),dict) else {}
    redrows=[["#","Status","Source","Destination","Outcome"]]
    for index,hop in enumerate(redirect_data.get("redirects",[]),1):
        redrows.append([str(index),str(hop.get("status_code","—")),_para(hop.get("source_url",""),styles["Tiny"]),_para(hop.get("destination_url",""),styles["Tiny"]),_para(hop.get("outcome",""),styles["Tiny"])])
    if len(redrows)==1: redrows.append(["—","—","No redirects observed","—","—"])
    story.append(_table(redrows,[.3*inch,.65*inch,2.1*inch,3.4*inch,.7*inch]))
    story.append(_para(f"Registered-domain comparison ({redirect_data.get('registered_domain_status','unavailable')}): {redirect_data.get('original_registered_domain') or 'unavailable'} to {redirect_data.get('final_registered_domain') or 'unavailable'}.",styles["Small"]))
    page=result.get("webpage_analysis",{}) if isinstance(result.get("webpage_analysis"),dict) else {}
    page_summary=(f"Forms: {len(page.get('forms',[]))}; password fields: {page.get('password_field_count',0)}; external form actions: {page.get('external_form_count',0)}; links: {len(page.get('links',[]))}; scripts: {len(page.get('scripts',[]))}; static HTML extraction only; page JavaScript was not executed.")
    story += [Paragraph("Webpage findings",styles["Section"]),_para("Page title: "+str(page.get("title") or "Unavailable"),styles["BodyText"]),_para(page_summary,styles["Small"])]
    if page.get("text"): story.append(_para("Extracted text: "+page["text"][:3000],styles["Small"]))
    if page.get("parse_errors"): story.append(_para(f"Malformed HTML reference URLs skipped: {len(page['parse_errors'])}.",styles["Small"]))
    story += [Paragraph("Risk score and rules",styles["Section"]),_para(risk.get("explanation"),styles["Small"])]
    risk_rows=[["Indicator","Hit?","Observed value","Source / state","Pts","Severity / explanation"]]
    for indicator in risk.get("indicators",[]):
        detected="Yes" if indicator.get("detected") is True else "No" if indicator.get("detected") is False else "Unknown"
        explanation=str(indicator.get("severity","unknown"))+" · "+str(indicator.get("explanation",""))
        if indicator.get("evidence_ids"):
            explanation += " Evidence IDs: " + ", ".join(indicator["evidence_ids"])
        risk_rows.append([_para(indicator.get("name",indicator.get("rule","")),styles["Tiny"]),detected,_para(str(indicator.get("observed_value")),styles["Tiny"]),_para(str(indicator.get("source_module",""))+" / "+str(indicator.get("analysis_status","")),styles["Tiny"]),str(indicator.get("score_contribution",0)),_para(explanation,styles["Tiny"])])
    if len(risk_rows)==1:
        for rule in risk.get("rules",[]): risk_rows.append([_para(rule.get("rule"),styles["Tiny"]),"Yes","—",_para("risk_analysis / observed",styles["Tiny"]),str(rule.get("weight",0)),_para(str(rule.get("severity","unknown"))+" · "+str(rule.get("finding","")),styles["Tiny"])])
    if len(risk_rows)==1: risk_rows.append(["No configured indicator","No","—","status unavailable","0","No positive configured indicators were observed; this does not establish safety."])
    story.append(_table(risk_rows,[1.22*inch,.65*inch,1.05*inch,1.05*inch,.4*inch,2.68*inch]))
    integrity = result.get("evidence_integrity", {})
    integrity_check = verify_integrity_log(result.get("evidence", []), integrity)
    integrity_text = (f"{integrity_check['checked']} record(s) checked; verified: {integrity_check['verified']}; "
                      f"log head: {integrity_check.get('head_sha256', 'unavailable')}. "
                      "This local SHA-256 linked log can reveal mismatches against the retained log; it is not a signature or legal chain-of-custody certification.")
    story += [Paragraph("Evidence integrity log",styles["Section"]),_para(integrity_text,styles["Small"])]
    case_integrity=result.get("investigation_integrity",{}) if isinstance(result.get("investigation_integrity"),dict) else {}
    case_check=result.get("investigation_integrity_verification",{}) if isinstance(result.get("investigation_integrity_verification"),dict) else {}
    story += [_para(f"Investigation record chain: {case_check.get('checked',case_integrity.get('entry_count',0))} evidence, timeline, and non-report artifact record(s); verified: {case_check.get('verified',False)}; head SHA-256: {case_check.get('head_sha256',case_integrity.get('head_sha256','unavailable'))}. The PDF byte digest is maintained externally to avoid a self-referential hash.",styles["Small"])]
    story.append(Paragraph("Structured evidence",styles["Section"]))
    evidence_rows=[["Evidence ID","Type / collector","Observation","Severity / status","Collected at","Related evidence IDs"]]
    for evidence in result.get("evidence",[]):
        collector=evidence.get("collector",evidence.get("source_module","unknown"))
        related=", ".join(evidence.get("related_evidence_ids",[]) or [])
        source_info=evidence.get("source_info",{})
        source_note=("Source: "+str(source_info.get("module"))) if isinstance(source_info,dict) and source_info.get("module") else ""
        evidence_rows.append([_para(evidence.get("id"),styles["Tiny"]),_para(str(evidence.get("evidence_type",""))+" / "+str(collector),styles["Tiny"]),_para(str(evidence.get("finding",""))+((" "+source_note) if source_note else ""),styles["Tiny"]),_para(str(evidence.get("severity",""))+" / "+str(evidence.get("collection_status","")),styles["Tiny"]),_para(evidence.get("observed_at","unavailable"),styles["Tiny"]),_para(related or "—",styles["Tiny"])])
    if len(evidence_rows)==1: evidence_rows.append(["—","—","No structured evidence was collected.","—","—","—"])
    story.append(_table(evidence_rows,[.95*inch,1.3*inch,2.6*inch,.9*inch,1.05*inch,1.1*inch]))
    graph=result.get("graph",{}) if isinstance(result.get("graph"),dict) else {}
    graph_nodes=graph.get("nodes",[]) if isinstance(graph.get("nodes",[]),list) else []
    graph_section=[Paragraph("Evidence correlation graph",styles["Section"])]
    if len(graph_nodes)>16: graph_section.append(_para(f"Compact diagram preview: 16 of {len(graph_nodes)} nodes. The paginated relationship table below contains all valid recorded edges.",styles["Tiny"]))
    graph_section.append(GraphFlowable(graph))
    story.append(KeepTogether(graph_section))
    edge_rows=[["Source","Relationship","Target"]]
    valid_ids={node.get("id") for node in graph_nodes if isinstance(node,dict) and isinstance(node.get("id"),str)}
    for edge in graph.get("edges",[]) if isinstance(graph.get("edges",[]),list) else []:
        if isinstance(edge,dict) and isinstance(edge.get("source"),str) and isinstance(edge.get("target"),str) and edge.get("source") in valid_ids and edge.get("target") in valid_ids:
            edge_rows.append([_para(edge["source"],styles["Tiny"]),_para(edge.get("relation",""),styles["Tiny"]),_para(edge["target"],styles["Tiny"])])
    if len(edge_rows)==1: edge_rows.append(["—","No graph relationships were collected.","—"])
    story += [Paragraph("Full graph relationship list",styles["Section"]),_table(edge_rows,[2.65*inch,1.8*inch,2.65*inch])]
    artifacts=result.get("artifacts",[]) if isinstance(result.get("artifacts",[]),list) else []
    screenshot_artifacts=[item for item in artifacts if isinstance(item,dict) and item.get("artifact_type")=="screenshot"]
    story.append(Paragraph("Captured screenshots and artifact hashes",styles["Section"]))
    if not screenshot_artifacts:
        story.append(_para("No screenshot artifact was retained. Screenshot collection may have been disabled, unavailable, or skipped for safety.",styles["Small"]))
    for artifact in screenshot_artifacts:
        artifact_path=Path(str(artifact.get("path",""))); expected_hash=str(artifact.get("sha256",""))
        story.append(_para(f"Screenshot SHA-256: {expected_hash}; bytes: {artifact.get('size_bytes','unknown')}; collected: {artifact.get('created_at','unavailable')}. Digest covers exact PNG file bytes.",styles["Tiny"]))
        if artifact_path.is_file() and expected_hash and _file_sha256(artifact_path)==expected_hash:
            try:
                photo=PDFImage(str(artifact_path),width=6.2*inch,height=3.4*inch,kind="proportional"); photo.hAlign="LEFT"; story.append(photo)
            except Exception:
                story.append(_para("Screenshot file exists but could not be embedded; its recorded digest is shown above.",styles["Small"]))
        else:
            story.append(_para("Screenshot file is unavailable or its bytes no longer match the recorded digest; image omitted.",styles["Small"]))
    timeline_rows=[["Analysis timestamp (UTC)","Event","Source / severity","Evidence IDs"]]
    for event in result.get("timeline",[]):
        linked=event.get("evidence_ids",[]) or []; shown=", ".join(linked[:6])
        if len(linked)>6: shown+=f" and {len(linked)-6} more"
        timeline_rows.append([_para(event.get("time",""),styles["Tiny"]),_para(event.get("description",""),styles["Tiny"]),_para(str(event.get("source_module",""))+" / "+str(event.get("severity","info")),styles["Tiny"]),_para(shown,styles["Tiny"])])
    story.append(KeepTogether([Paragraph("Investigation timeline",styles["Section"]),_table(timeline_rows,[1.45*inch,3.85*inch,1.05*inch,1.1*inch])]))
    limitation="LOW RISK is not a safe-site guarantee. Technical DNS/TLS lookup failures do not themselves add or remove risk points; unavailable required core observations produce INCONCLUSIVE. Timeline entries are PhishTrace collection/analysis timestamps, not original website event times. Evidence may be unavailable due to DNS/network failures, HTTP errors, response limits, or safety blocks. Static parsing does not execute JavaScript. This tool cannot establish ownership, intent, compromise, or legal chain of custody."
    story += [Paragraph("Limitations and final assessment",styles["Section"]),_para(limitation,styles["Small"])]
    for note in result.get("limitations",[]): story.append(_para("• "+str(note),styles["Small"]))
    if domain.get("errors"): story.append(_para("Domain/DNS collection errors: "+str(domain["errors"])[:2000],styles["Tiny"]))
    if _MISSING_GLYPHS: story.append(_para("Glyphs unavailable in the bundled font were represented by Unicode code-point tokens: "+", ".join(f"U+{code:04X}" for code in sorted(_MISSING_GLYPHS)[:50]),styles["Tiny"]))
    def footer(canvas,doc):
        canvas.saveState(); canvas.setFont(_FONT_REGULAR,7); canvas.setFillColor(colors.HexColor("#64748B")); canvas.drawString(.55*inch,doc.pagesize[1]-.32*inch,f"PhishTrace | Investigation {investigation_id}"); canvas.restoreState()
        canvas.saveState(); canvas.setFont(_FONT_REGULAR,7); canvas.setFillColor(colors.HexColor("#64748B")); canvas.drawString(.55*inch,.35*inch,"PhishTrace · local forensic analysis · heuristic assessment only"); canvas.drawRightString(doc.pagesize[0]-.55*inch,.35*inch,f"Page {doc.page}"); canvas.restoreState()
    doc=SimpleDocTemplate(str(path),pagesize=landscape(letter),rightMargin=.55*inch,leftMargin=.55*inch,topMargin=.55*inch,bottomMargin=.6*inch,title="PhishTrace Investigation Report",author="PhishTrace")
    doc.build(story,onFirstPage=footer,onLaterPages=footer)
    digest=_file_sha256(path); generated=datetime.now(timezone.utc).isoformat()
    meta={"path":str(path),"sha256":digest,"generated_at":generated}
    sidecar.write_text(f"{digest}  {path.name}\n",encoding="utf-8")
    return meta

def generate_pdf(result:dict,report_dir:str|Path)->dict:
    with _REPORT_LOCK:
        return _generate_pdf_unlocked(result,report_dir)
