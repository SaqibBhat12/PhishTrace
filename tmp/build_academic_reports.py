from __future__ import annotations

from pathlib import Path
from textwrap import wrap
import math
import re

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_LINE_SPACING
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(r"E:\PT\PhishTrace")
OUT = ROOT / "academic_reports"
ASSETS = ROOT / "tmp" / "report_assets"
OLD = ROOT / "tmp" / "baseline_archive" / "PhishTrace"
OUT.mkdir(parents=True, exist_ok=True)
ASSETS.mkdir(parents=True, exist_ok=True)

GREEN = "1E5631"
GREEN_DARK = "123B24"
GREEN_LIGHT = "E9F2EB"
GREEN_PALE = "F5F8F5"
INK = "202820"
GREY = "66716A"
WHITE = "FFFFFF"
FONT_REG = ROOT / "assets" / "fonts" / "DejaVuSans.ttf"
FONT_BOLD = ROOT / "assets" / "fonts" / "DejaVuSans-Bold.ttf"


def font(size: int, bold: bool = False):
    path = FONT_BOLD if bold else FONT_REG
    return ImageFont.truetype(str(path), size)


def text_center(draw, xy, text, f, fill):
    x, y = xy
    box = draw.textbbox((0, 0), text, font=f)
    draw.text((x - (box[2] - box[0]) / 2, y - (box[3] - box[1]) / 2), text, font=f, fill=fill)


def draw_box(draw, box, title, subtitle=None, fill="#F5F8F5", outline="#1E5631", title_font=None):
    draw.rounded_rectangle(box, radius=10, fill=fill, outline=outline, width=3)
    x1, y1, x2, y2 = box
    text_center(draw, ((x1+x2)/2, y1+30), title, title_font or font(21, True), "#123B24")
    if subtitle:
        lines = wrap(subtitle, width=max(16, int((x2-x1)/12)))
        for i, line in enumerate(lines[:3]):
            text_center(draw, ((x1+x2)/2, y1+59+i*22), line, font(14), "#52655A")


def arrow(draw, start, end, color="#407A50", width=4):
    draw.line([start, end], fill=color, width=width)
    angle = math.atan2(end[1]-start[1], end[0]-start[0])
    size = 13
    points = [end,
              (end[0]-size*math.cos(angle-.48), end[1]-size*math.sin(angle-.48)),
              (end[0]-size*math.cos(angle+.48), end[1]-size*math.sin(angle+.48))]
    draw.polygon(points, fill=color)


def make_architecture(current: bool, path: Path):
    w, h = (1600, 900) if current else (1600, 720)
    im = Image.new("RGB", (w, h), "#FFFFFF")
    d = ImageDraw.Draw(im)
    title = "PHISHTRACE 2.0  |  CURRENT EVIDENCE + ADVISORY ARCHITECTURE" if current else "PHISHTRACE BASELINE  |  EVIDENCE-FIRST ARCHITECTURE"
    d.text((54, 32), title, font=font(24, True), fill="#123B24")
    d.line((54, 72, w-54, 72), fill="#1E5631", width=3)
    if not current:
        boxes = {
            "analyst": (60, 145, 285, 250), "flask": (350, 145, 590, 250),
            "url": (660, 125, 910, 225), "safe": (660, 275, 910, 375),
            "collect": (990, 115, 1260, 385), "store": (1320, 145, 1540, 250),
            "outputs": (1320, 330, 1540, 480), "risk": (990, 470, 1260, 575),
        }
        draw_box(d, boxes["analyst"], "Analyst", "single authorized URL")
        draw_box(d, boxes["flask"], "Flask interface", "dashboard · case · exports")
        draw_box(d, boxes["url"], "URL analyzer", "parse · normalize · indicators")
        draw_box(d, boxes["safe"], "Safe network gate", "public IP checks · pinning · bounds")
        draw_box(d, boxes["collect"], "Collectors", "DNS / TLS\nredirects + bounded HTTP\nstatic HTML only")
        draw_box(d, boxes["store"], "SQLite", "case snapshot + evidence")
        draw_box(d, boxes["outputs"], "Analyst views", "graph · timeline · PDF")
        draw_box(d, boxes["risk"], "Rule engine", "distinct evidence-backed points\nincomplete core = INCONCLUSIVE")
        arrow(d,(285,197),(350,197)); arrow(d,(590,185),(660,175)); arrow(d,(590,210),(660,325))
        arrow(d,(910,325),(990,260)); arrow(d,(910,175),(990,180)); arrow(d,(1260,225),(1320,197))
        arrow(d,(1260,305),(1320,395)); arrow(d,(1125,385),(1125,470)); arrow(d,(1260,520),(1375,250))
        d.text((64, 620), "Not present in this snapshot: Random Forest advisory, rendered Chromium inspection, animated green terminal interface.", font=font(16), fill="#52655A")
    else:
        boxes = {
            "analyst": (45, 135, 250, 235), "ui": (300, 135, 530, 235), "url": (600, 115, 835, 215),
            "ml": (600, 260, 835, 360), "broker": (900, 115, 1150, 215),
            "collect": (900, 270, 1150, 545), "intel": (600, 430, 835, 565),
            "evidence": (1210, 160, 1460, 320), "views": (1210, 410, 1460, 580),
        }
        draw_box(d, boxes["analyst"], "Analyst", "authorized investigation")
        draw_box(d, boxes["ui"], "Flask + terminal UI", "green phosphor effects · controls")
        draw_box(d, boxes["url"], "URL analysis", "shared 19-feature extractor")
        draw_box(d, boxes["ml"], "Random Forest", "local binary URL advisory")
        draw_box(d, boxes["broker"], "Safe request broker", "public-IP validation · DNS pinning")
        draw_box(d, boxes["collect"], "Collectors", "DNS / TLS · redirects · static HTML\nPlaywright rendered inspection\nGET-only · bounded · fresh context")
        draw_box(d, boxes["intel"], "Optional intelligence", "RDAP / WHOIS / reputation\nopt-in; target sharing gated", title_font=font(17, True))
        draw_box(d, boxes["evidence"], "SQLite evidence store", "canonical case JSON · evidence IDs\nprovenance · integrity chain", title_font=font(18, True))
        draw_box(d, boxes["views"], "Derived views", "rule score · graph · timeline\nPDF · JSON / CSV exports")
        arrow(d,(250,185),(300,185)); arrow(d,(530,170),(600,165)); arrow(d,(530,205),(600,310))
        arrow(d,(835,165),(900,165)); d.line([(835,310),(870,310),(870,610),(1185,610),(1185,300)], fill="#407A50", width=4); arrow(d,(1185,300),(1195,300)); arrow(d,(1150,165),(1195,210))
        arrow(d,(835,490),(900,465)); arrow(d,(1150,435),(1195,310)); arrow(d,(1335,320),(1335,410))
        d.text((57, 650), "ML advisory stays separate from heuristic score; incomplete core collection remains INCONCLUSIVE.", font=font(17, True), fill="#1E5631")
        d.text((57, 694), "Browser requests are intercepted and routed through the same safe fetcher. No credentials, forms or downloads are submitted.", font=font(15), fill="#52655A")
    im.save(path)


def make_workflow(path: Path, current: bool):
    labels = ["1  URL\nparse", "2  Domain\nDNS / TLS", "3  Redirect\nchain", "4  Page\ninspection", "5  Evidence\n+ risk", "6  Correlate\n+ report"]
    if current:
        labels[0] = "1  URL +\nlocal RF advisory"
        labels[3] = "4  Static +\nrendered page"
    w, h = 1500, 340
    im = Image.new("RGB", (w, h), "#FFFFFF"); d = ImageDraw.Draw(im)
    d.text((45, 28), "INVESTIGATION WORKFLOW", font=font(23, True), fill="#123B24")
    xs = [55, 300, 545, 790, 1035, 1280]
    for i, (x, label) in enumerate(zip(xs, labels)):
        box=(x,120,x+175,235)
        d.rounded_rectangle(box, radius=10, fill="#F5F8F5", outline="#1E5631", width=3)
        for j,line in enumerate(label.split("\n")):
            text_center(d,((box[0]+box[2])/2,158+j*26),line,font(18,True),"#123B24")
        if i < len(xs)-1:
            arrow(d,(x+178,177),(xs[i+1]-12,177))
    d.text((55, 275), "Required stage failure is preserved as unavailable / partial evidence; it does not imply safety.", font=font(15), fill="#52655A")
    im.save(path)


def make_ui_effects(path: Path):
    w, h = 1500, 480
    im = Image.new("RGB", (w,h), "#030704"); d=ImageDraw.Draw(im)
    d.text((48,30), "TERMINAL UI INTERACTION MODEL  |  SOURCE-DERIVED SCHEMATIC", font=font(22,True), fill="#66F279")
    d.line((48,70,w-48,70), fill="#286636", width=2)
    items=[("CLICK", "phosphor pulse", "control ripple", "local link overlay"),
           ("TYPE", "green caret", "focus glow", "input activity pulse"),
           ("SCROLL", "top progress trace", "viewport reveal", "background code rain"),
           ("OPEN", "panel unfold", "terminal chrome", "depth + glow")]
    x0=55; gap=25; bw=335
    for i,(title,*lines) in enumerate(items):
        x=x0+i*(bw+gap); box=(x,125,x+bw,375)
        d.rectangle(box,fill="#071108",outline="#3BE955",width=2)
        d.rectangle((x,125,x+bw,158),fill="#102815",outline="#3BE955",width=1)
        d.text((x+15,135),f"0{i+1}  /  {title}",font=font(15,True),fill="#93FFA0")
        for j,line in enumerate(lines):
            d.text((x+20,190+j*43),f"> {line}",font=font(15),fill="#61C86E")
    d.text((55,420), "Reduced-motion preference disables continuous animation and tilt; the effects add no external package.", font=font(14), fill="#76A77E")
    im.save(path)


def make_confusion(path: Path):
    w,h=920,560
    im=Image.new("RGB",(w,h),"#FFFFFF"); d=ImageDraw.Draw(im)
    d.text((42,28),"FINAL HOLDOUT CONFUSION MATRIX  |  POSITIVE = PHISHING",font=font(19,True),fill="#123B24")
    cells=[("True negative",25868,"#DCEEE0"),("False positive",1101,"#F4E6D4"),("False negative",664,"#F4E6D4"),("True positive",32621,"#C5E9CC")]
    x0,y0=240,130; cw,ch=270,145
    d.text((405,88),"Predicted",font=font(16,True),fill="#123B24")
    d.text((279,115),"Legitimate",font=font(14),fill="#52655A"); d.text((562,115),"Phishing",font=font(14),fill="#52655A")
    d.text((62,275),"Actual\nclass",font=font(15,True),fill="#123B24",spacing=4)
    d.text((133,176),"Legitimate",font=font(14),fill="#52655A"); d.text((150,331),"Phishing",font=font(14),fill="#52655A")
    for i,(label,value,color) in enumerate(cells):
        r=i//2;c=i%2;x=x0+c*cw;y=y0+r*ch
        d.rectangle((x,y,x+cw-8,y+ch-8),fill=color,outline="#1E5631",width=2)
        text_center(d,(x+(cw-8)/2,y+53),f"{value:,}",font(29,True),"#123B24")
        text_center(d,(x+(cw-8)/2,y+99),label,font(15),"#405948")
    d.text((45,470),"N = 60,254 grouped-domain holdout examples. Threshold selected on validation only.",font=font(14),fill="#52655A")
    d.text((45,500),"Confusion counts: TN 25,868 · FP 1,101 · FN 664 · TP 32,621",font=font(15,True),fill="#1E5631")
    im.save(path)


def set_cell_shading(cell, fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = tc_pr.find(qn("w:shd"))
    if shd is None:
        shd=OxmlElement("w:shd"); tc_pr.append(shd)
    shd.set(qn("w:fill"),fill)


def set_cell_margins(cell, top=75, start=90, bottom=75, end=90):
    tc=cell._tc; tcPr=tc.get_or_add_tcPr()
    tcMar=tcPr.first_child_found_in("w:tcMar")
    if tcMar is None:
        tcMar=OxmlElement("w:tcMar"); tcPr.append(tcMar)
    for m,v in (("top",top),("start",start),("bottom",bottom),("end",end)):
        node=tcMar.find(qn(f"w:{m}"))
        if node is None: node=OxmlElement(f"w:{m}"); tcMar.append(node)
        node.set(qn("w:w"),str(v)); node.set(qn("w:type"),"dxa")


def set_repeat_table_header(row):
    trPr=row._tr.get_or_add_trPr(); tblHeader=OxmlElement("w:tblHeader"); tblHeader.set(qn("w:val"),"true"); trPr.append(tblHeader)


def set_keep_with_next(paragraph):
    paragraph.paragraph_format.keep_with_next=True


def add_field(run, instruction):
    fldChar1=OxmlElement('w:fldChar'); fldChar1.set(qn('w:fldCharType'),'begin')
    instr=OxmlElement('w:instrText'); instr.set(qn('xml:space'),'preserve'); instr.text=instruction
    fldChar2=OxmlElement('w:fldChar'); fldChar2.set(qn('w:fldCharType'),'separate')
    text=OxmlElement('w:t'); text.text='1'
    fldChar3=OxmlElement('w:fldChar'); fldChar3.set(qn('w:fldCharType'),'end')
    run._r.append(fldChar1); run._r.append(instr); run._r.append(fldChar2); run._r.append(text); run._r.append(fldChar3)


def add_bookmark(paragraph, name):
    number=getattr(paragraph.part.document,'_phishtrace_bookmark_id',0)+1
    paragraph.part.document._phishtrace_bookmark_id=number
    start=OxmlElement('w:bookmarkStart'); start.set(qn('w:id'),str(number)); start.set(qn('w:name'),name)
    end=OxmlElement('w:bookmarkEnd'); end.set(qn('w:id'),str(number))
    paragraph._p.insert(0,start); paragraph._p.append(end)


def add_page_ref(paragraph, name):
    run=paragraph.add_run(); run_format(run,size=10,color=INK); add_field(run,f'PAGEREF {name} \\h')


def setup_doc(version_label: str, is_current: bool):
    doc=Document()
    sec=doc.sections[0]
    sec.page_width=Inches(8.5); sec.page_height=Inches(11)
    sec.left_margin=Inches(.9); sec.right_margin=Inches(.9); sec.top_margin=Inches(.8); sec.bottom_margin=Inches(.75)
    sec.header_distance=Inches(.35); sec.footer_distance=Inches(.3)
    sec.different_first_page_header_footer=True
    styles=doc.styles
    normal=styles['Normal']; normal.font.name='Times New Roman'; normal.font.size=Pt(12); normal.font.color.rgb=RGBColor(0,0,0)
    normal._element.rPr.rFonts.set(qn('w:eastAsia'),'Times New Roman')
    normal.paragraph_format.alignment=WD_ALIGN_PARAGRAPH.JUSTIFY
    normal.paragraph_format.line_spacing=1.35; normal.paragraph_format.space_after=Pt(8)
    normal.paragraph_format.first_line_indent=Inches(.3)
    for name,size in [('Title',21),('Subtitle',13),('Heading 1',14),('Heading 2',12),('Heading 3',12)]:
        st=styles[name]; st.font.name='Times New Roman'; st.font.size=Pt(size); st.font.bold=name!='Subtitle'; st.font.color.rgb=RGBColor(0,0,0)
        st._element.rPr.rFonts.set(qn('w:eastAsia'),'Times New Roman')
        st.paragraph_format.space_before=Pt(14 if name.startswith('Heading') else 0)
        st.paragraph_format.space_after=Pt(8)
        if name.startswith('Heading'): st.paragraph_format.keep_with_next=True
    # Word's built-in Title style has a blue bottom rule; the reference cover is plain.
    title_ppr=styles['Title']._element.get_or_add_pPr()
    title_border=title_ppr.find(qn('w:pBdr'))
    if title_border is not None: title_ppr.remove(title_border)
    styles['Heading 1'].paragraph_format.alignment=WD_ALIGN_PARAGRAPH.CENTER
    styles['Heading 2'].paragraph_format.alignment=WD_ALIGN_PARAGRAPH.LEFT
    styles['Heading 3'].paragraph_format.alignment=WD_ALIGN_PARAGRAPH.LEFT
    header=sec.header.paragraphs[0]; header.text=''
    footer=sec.footer.paragraphs[0]; footer.alignment=WD_ALIGN_PARAGRAPH.RIGHT
    pn=footer.add_run(); pn.font.name='Times New Roman'; pn.font.size=Pt(10); pn.font.color.rgb=RGBColor(0,0,0); add_field(pn,'PAGE')
    # Ask Word and compatible office software to refresh fields on open.
    settings=doc.settings.element; update=OxmlElement('w:updateFields'); update.set(qn('w:val'),'true'); settings.append(update)
    return doc


def run_format(run, size=None, bold=None, italic=None, color=None, font_name='Cambria'):
    font_name='Times New Roman'
    run.font.name=font_name; run._element.rPr.rFonts.set(qn('w:eastAsia'),font_name)
    if size is not None: run.font.size=Pt(size)
    if bold is not None: run.bold=bold
    if italic is not None: run.italic=italic
    if color: run.font.color.rgb=RGBColor(0,0,0)


def body(doc, text, bold_prefix=None):
    p=doc.add_paragraph()
    p.paragraph_format.widow_control=True
    p.paragraph_format.alignment=WD_ALIGN_PARAGRAPH.JUSTIFY
    if bold_prefix and text.startswith(bold_prefix):
        run_format(p.add_run(bold_prefix),bold=True,color=GREEN_DARK)
        p.add_run(text[len(bold_prefix):])
    else: p.add_run(text)
    return p


def bullet(doc, text, level=0):
    p=doc.add_paragraph(style='List Bullet' if level==0 else 'List Bullet 2')
    p.paragraph_format.left_indent=Inches(.25 + .22*level); p.paragraph_format.first_line_indent=Inches(-.13)
    p.paragraph_format.space_after=Pt(3); p.add_run(text)
    return p


def heading(doc, text, level=1):
    p=doc.add_heading(text,level=level); set_keep_with_next(p); return p


def new_page(doc):
    p=doc.add_paragraph(); p.add_run().add_break(WD_BREAK.PAGE)


def add_table(doc, headers, rows, widths=None, font_size=8.5):
    table=doc.add_table(rows=1, cols=len(headers)); table.alignment=WD_TABLE_ALIGNMENT.CENTER; table.autofit=False
    if widths is None: widths=[6.65/len(headers)]*len(headers)
    for i,h in enumerate(headers):
        cell=table.rows[0].cells[i]; cell.width=Inches(widths[i]); cell.vertical_alignment=WD_CELL_VERTICAL_ALIGNMENT.CENTER; set_cell_margins(cell,top=90,bottom=90)
        p=cell.paragraphs[0]; p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.space_after=Pt(0)
        rr=p.add_run(str(h)); run_format(rr,size=max(9.5,font_size),bold=True,color=INK)
    set_repeat_table_header(table.rows[0])
    for ridx,row in enumerate(rows):
        cells=table.add_row().cells
        for i,value in enumerate(row):
            cell=cells[i]; cell.width=Inches(widths[i]); cell.vertical_alignment=WD_CELL_VERTICAL_ALIGNMENT.TOP; set_cell_margins(cell)
            p=cell.paragraphs[0]; p.paragraph_format.space_after=Pt(1); p.paragraph_format.line_spacing=1.08
            rr=p.add_run(str(value)); run_format(rr,size=max(9.5,font_size),color=INK)
    tablePr=table._tbl.tblPr
    borders=OxmlElement('w:tblBorders')
    for edge in ('top','left','bottom','right','insideH','insideV'):
        el=OxmlElement(f'w:{edge}'); el.set(qn('w:val'),'single'); el.set(qn('w:sz'),'6'); el.set(qn('w:color'),'000000'); borders.append(el)
    tablePr.append(borders)
    doc.add_paragraph().paragraph_format.space_after=Pt(1)
    return table


def image(doc,path,width=6.45,caption=None):
    p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.space_after=Pt(2)
    p.add_run().add_picture(str(path),width=Inches(width))
    if caption:
        cp=doc.add_paragraph(); cp.alignment=WD_ALIGN_PARAGRAPH.CENTER; cp.paragraph_format.space_after=Pt(8)
        run_format(cp.add_run(caption),size=8.5,italic=True,color=GREY)
        m=re.match(r'Figure\s+(\d+)\.',caption)
        if m: add_bookmark(cp,f'figure_{m.group(1)}')


def front_matter(doc, version_label, abstract, current):
    # Cover follows the university example: centered serif type, PRN/name table and seal.
    for _ in range(2): doc.add_paragraph()
    p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; run_format(p.add_run('A PROJECT REPORT ON'),size=15,bold=True,color=INK)
    p=doc.add_paragraph(style='Title'); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.space_before=Pt(16); p.paragraph_format.space_after=Pt(24)
    run_format(p.add_run('PhishTrace: A Lightweight Forensic Analyzer for Suspicious URLs'),size=21,bold=True,color=INK)
    p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.space_before=Pt(12)
    label='EARLIER VERSION — WITHOUT RANDOM FOREST — NAVY INTERFACE' if not current else 'CURRENT VERSION — RANDOM FOREST ADVISORY — GREEN TERMINAL INTERFACE'
    run_format(p.add_run(label),size=10,bold=True,color=INK)
    p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.space_before=Pt(22)
    run_format(p.add_run('BACHELOR OF TECHNOLOGY\nIN\nCSIT (CYBER SECURITY)'),size=14,bold=True,color=INK)
    p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.space_before=Pt(14)
    run_format(p.add_run('SUBMITTED BY'),size=12,color=INK)
    p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.space_before=Pt(8)
    run_format(p.add_run('GROUP NO: [Insert group number]'),size=11,color=INK)
    names=['Geet Jain','Saad S','Saqib Javeed','Shrawani Dongre']
    roster=add_table(doc,['PRN','NAME OF THE STUDENT'],[['[Insert PRN]',name] for name in names],widths=[1.65,4.9],font_size=10.5)
    for row in roster.rows:
        for cell in row.cells:
            for p in cell.paragraphs: p.alignment=WD_ALIGN_PARAGRAPH.CENTER
    p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.space_before=Pt(10)
    run_format(p.add_run('UNDER THE GUIDANCE OF\nProf. Pallavi Shingade'),size=12,color=INK)
    p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.space_before=Pt(8)
    p.add_run().add_picture(str(ASSETS/'sspu_seal.png'),width=Inches(1.15))
    p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.space_before=Pt(6)
    run_format(p.add_run('SCHOOL OF COMPUTER SCIENCE AND INFORMATION TECHNOLOGY\nSYMBIOSIS SKILLS AND PROFESSIONAL UNIVERSITY, PUNE\nACADEMIC YEAR [Insert academic year]'),size=10.5,bold=True,color=INK)

    new_page(doc)
    p=heading(doc,'Certificate',1); add_bookmark(p,'certificate')
    body(doc,f"This is to certify that the project report titled “PhishTrace: A Lightweight Forensic Analyzer for Suspicious URLs — {version_label}” is a record of the semester integrated project carried out by Geet Jain, Saad S, Saqib Javeed and Shrawani Dongre, students of B.Tech CSIT (Cybersecurity), Symbiosis Skills and Professional University, Pune, under the guidance of Prof. Pallavi Shingade.")
    body(doc,"The report describes the project scope, system design, implementation, controlled verification and limitations for the version identified on the cover. The signatures and institutional approval below are intentionally left for completion by the students and project guide.")
    doc.add_paragraph('\n\n')
    add_table(doc,['Student signatures','Project guide','Department / institute'],[['Geet Jain\nSignature: __________________','Prof. Pallavi Shingade\nSignature: __________________','Department of CSIT\nSeal: __________________'],['Saad S\nSignature: __________________','Date: __________________','Date: __________________'],['Saqib Javeed\nSignature: __________________','',''],['Shrawani Dongre\nSignature: __________________','','']],widths=[2.2,2.2,2.2],font_size=8.5)

    new_page(doc)
    p=heading(doc,'Student Declaration',1); add_bookmark(p,'declaration')
    body(doc,"We declare that this report documents the PhishTrace project version named on the cover. The implementation, experiments and verification records described here are attributed to their sources, and the limitations are stated where results are incomplete or not independently verified. The dataset benchmark is reported only for the supplied, grouped holdout and is not presented as a guarantee of performance on new phishing campaigns.")
    body(doc,"This declaration does not replace the university’s required originality, citation or submission procedures. Any final institutional declaration wording should be checked against the current university form before signing.")
    doc.add_paragraph('\n\n')
    add_table(doc,['Student','Signature','Date'],[[name,'________________________','________________'] for name in ['Geet Jain','Saad S','Saqib Javeed','Shrawani Dongre']],widths=[2.2,2.4,2.0],font_size=9)

    new_page(doc)
    p=heading(doc,'Abstract',1); add_bookmark(p,'abstract')
    body(doc,abstract)
    p=doc.add_paragraph(); p.paragraph_format.space_before=Pt(8)
    run_format(p.add_run('Keywords: '),bold=True,color=INK); run_format(p.add_run('phishing forensics, URL analysis, evidence correlation, explainable risk scoring, Flask, SQLite'),size=10)

    new_page(doc)
    p=heading(doc,'Acknowledgement',1); add_bookmark(p,'acknowledgement')
    body(doc,"We thank Prof. Pallavi Shingade, Assistant Professor in the Department of CSIT, for her guidance on the project and its academic direction. We also acknowledge Symbiosis Skills and Professional University for providing the academic setting in which the integrated project was developed.")
    if current:
        body(doc,"We thank the custodians of the user-supplied PhishTank export and the UCI Machine Learning Repository for the source data used in the URL-model experiment. The data were processed locally; the URLs in the files were not visited for model training.")
    else:
        body(doc,"We acknowledge the controlled local test fixtures and the prior Progress Review-II verification record as evidence of the baseline implementation’s reported behavior. The historical verification record is distinguished from the fresh rerun summarized in this report.")
    body(doc,"We also thank the open-source communities whose Python, Flask, SQLite, NetworkX, ReportLab and testing tools support the project. This acknowledgement does not imply endorsement of PhishTrace by those projects.")

    new_page(doc)
    heading(doc,'Table of Contents',1)
    toc=[('CERTIFICATE','', 'certificate'),('STUDENT DECLARATION','', 'declaration'),('ABSTRACT','', 'abstract'),('ACKNOWLEDGEMENT','', 'acknowledgement'),
         ('CHAPTER I','INTRODUCTION','chapter_1'),('CHAPTER II','LITERATURE REVIEW AND BACKGROUND STUDY','chapter_2'),
         ('CHAPTER III','SUBJECT-WISE INTEGRATION','chapter_3'),('CHAPTER IV','SYSTEM DESIGN AND METHODOLOGY','chapter_4'),
         ('CHAPTER V','IMPLEMENTATION AND DEVELOPMENT','chapter_5'),('CHAPTER VI','TESTING, RESULTS AND DISCUSSION','chapter_6'),
         ('CHAPTER VII','CONCLUSION AND FUTURE SCOPE','chapter_7'),('CHAPTER VIII','REFERENCES','chapter_8'),
         ('LIST OF FIGURES','', 'list_figures'),('LIST OF TABLES','', 'list_tables'),('LIST OF ABBREVIATIONS','', 'list_abbreviations')]
    tt=add_table(doc,['CONTENTS','SECTION','PAGE'],[(a,b,'') for a,b,_ in toc],widths=[1.45,4.55,.65],font_size=10)
    for i,(_,_,ref) in enumerate(toc,1): add_page_ref(tt.rows[i].cells[2].paragraphs[0],ref)

    new_page(doc)
    p=heading(doc,'List of Figures',1); add_bookmark(p,'list_figures')
    figs=['Figure 1. System architecture','Figure 2. Investigation workflow']
    if current: figs += ['Figure 3. Terminal UI interaction model (source-derived schematic)','Figure 4. URL-only Random Forest holdout confusion matrix']
    else: figs += ['Figure 3. Archived baseline dashboard screenshot']
    ft=add_table(doc,['SR. NO.','FIGURE NAME','PAGE NO.'],[[f'Fig. {i+1}',f,''] for i,f in enumerate(figs)],widths=[1.0,4.7,.95],font_size=10)
    for i in range(1,len(figs)+1): add_page_ref(ft.rows[i].cells[2].paragraphs[0],f'figure_{i}')

    new_page(doc)
    p=heading(doc,'List of Tables',1); add_bookmark(p,'list_tables')
    tables=['Project objectives and outcomes','Related approaches and project gap','Subject and skill integration','Requirements and architecture components','Module inventory and version differences','Verification results and limitations']
    if current: tables += ['Dataset preparation and labels','Random Forest final-holdout metrics','Local performance sample']
    add_table(doc,['SR. NO.','TABLE NAME'],[[f'Table {i+1}',t] for i,t in enumerate(tables)],widths=[1.25,5.4],font_size=10)

    new_page(doc)
    p=heading(doc,'List of Abbreviations',1); add_bookmark(p,'list_abbreviations')
    abbreviations=[('AI','Artificial Intelligence'),('DNS','Domain Name System'),('HTML','HyperText Markup Language'),('HTTPS','HyperText Transfer Protocol Secure'),('IP','Internet Protocol'),('JSON','JavaScript Object Notation'),('PDF','Portable Document Format'),('PSL','Public Suffix List'),('RF','Random Forest'),('SHA-256','Secure Hash Algorithm, 256-bit'),('SQLite','Serverless SQL database engine'),('TLS','Transport Layer Security'),('URL','Uniform Resource Locator')]
    if not current: abbreviations=[x for x in abbreviations if x[0]!='RF']
    add_table(doc,['ABBREVIATED WORD','EXPANSION'],abbreviations,widths=[2.0,4.65],font_size=10)


OLD_ABSTRACT=("PhishTrace is a local Flask application that treats a suspicious URL as the start of a small forensic investigation. The October 2026 baseline accepts HTTP and HTTPS URLs, parses URL components, applies lexical and host indicators, validates public destinations, collects DNS/TLS and bounded redirect observations, and extracts selected facts from static HTML. It stores findings in SQLite, builds an evidence graph and UTC analysis timeline, calculates a transparent rule-based score, and creates a paginated PDF report. The interface is a dark navy workbench with dashboard, intake, history, evidence, case and report pages.\n\nThe baseline is evidence-first and does not use a trained Random Forest or other machine-learning model. It also does not render remote JavaScript pages; the page collector is a bounded static parser. Its safe-network policy blocks private and reserved destinations and pins validated IPs. In the archived controlled local case, the application recorded 26 evidence rows, 8 graph nodes, 7 graph edges and 7 chronological events; a 37-point synthetic result remained INCONCLUSIVE because core inspection was incomplete. The historical Review-II record reports 61 passing tests and a successful controlled browser/UI E2E. A fresh rerun in the current environment passed 59 tests; two PDF text checks could not start because Poppler’s pdftotext executable was unavailable. These results verify a bounded baseline workflow, not phishing-detection accuracy or production security.")

NEW_ABSTRACT=("This report documents the current PhishTrace 2.0 demonstration build, a local Flask and SQLite forensic workbench with evidence-linked URL, DNS/TLS, redirect, static-page and rendered-page observations; risk rules; an evidence graph; a UTC timeline; PDF reports; and JSON/CSV exports. It also describes two later additions: a local Random Forest advisory trained from user-provided PhishTank and UCI PhiUSIIL CSV data, and a green terminal-style interface with click, typing, scroll, panel and navigation effects.\n\nThe model uses 19 URL-derived features and is kept separate from the evidence-based rule score. On a registered-domain-disjoint final holdout of 60,254 rows, the saved candidate measured 97.07% accuracy, 96.74% precision, 98.01% recall, 4.08% false-positive rate and 1.99% false-negative rate. These figures describe the supplied dataset split, not future or live phishing campaigns. A completed controlled UI/E2E run before the latest green UI refresh exercised the model advisory without changing the heuristic verdict. After the terminal UI changes, 105 non-browser tests passed and two optional Poppler tests were skipped; the full suite stalled at its first Chromium test in this environment, leaving five browser-inspection tests unverified. The app remains suitable for local academic demonstration, with browser and visual verification still incomplete for the latest UI revision.")


def add_cover_chapter(doc,title):
    new_page(doc)
    p=doc.add_heading('',level=1); p.paragraph_format.page_break_before=False
    n=int(title.split('.',1)[0]); roman={1:'I',2:'II',3:'III',4:'IV',5:'V',6:'VI',7:'VII',8:'VIII'}[n]
    p.add_run(f'CHAPTER {roman}\n{title.split(". ",1)[1].upper()}')
    p.alignment=WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_after=Pt(24)
    add_bookmark(p,f'chapter_{n}')


def add_chapter_1(doc,current):
    add_cover_chapter(doc,'1. Introduction')
    heading(doc,'1.1 Background and real-world problem',2)
    body(doc,"Phishing investigations require more than a yes/no label. An analyst needs to understand how a link is structured, where it resolves, how it redirects, what the page exposes, and which observations support a conclusion. A single URL can combine deceptive subdomains, encoded values, internationalized names, dynamic page content and third-party submission targets. A useful educational tool should preserve these facts in a form that another reviewer can inspect.")
    body(doc,"The supplied PhishTrace research paper frames the system as a lightweight evidence-collection and correlation workbench. It distinguishes the investigator’s need to explain an assessment from the classifier’s task of assigning a label. This report follows that evidence-first framing and compares two concrete project snapshots: the archived October baseline and the current 2.0 demonstration build.")
    heading(doc,'1.2 Problem statement',2)
    body(doc,"Given one URL that an analyst is authorized to examine, PhishTrace should collect bounded technical observations, record unavailable stages explicitly, relate findings to one another, and produce a reviewable heuristic assessment. It must prevent the local analyzer from being used to reach private networks and must not interpret missing information as evidence of safety.")
    heading(doc,'1.3 Project objectives',2)
    rows=[('O1','Parse and normalize a submitted HTTP/HTTPS URL and expose useful structural indicators.'),('O2','Collect safe DNS/TLS, redirect and webpage observations while retaining collection status.'),('O3','Store evidence with identifiers and provenance; derive an explainable additive score.'),('O4','Correlate evidence through a graph and chronological timeline and produce a PDF report.'),('O5','Current version only: evaluate an optional URL-only Random Forest advisory and refresh the interface.')]
    add_table(doc,['ID','Objective'],rows,widths=[.65,6.0],font_size=9)
    heading(doc,'1.4 Scope and constraints',2)
    body(doc,"Both versions are local single-analyst prototypes. They do not authenticate users, provide a multi-tenant case-management service, determine legal intent, or guarantee that a URL is safe. Network analysis is bounded and intended for authorized public HTTP/HTTPS destinations. The baseline examines static HTML only. The current source includes a routed Playwright collector, but the latest Chromium verification did not complete in the available environment.")
    if current:
        body(doc,"The current Random Forest uses only URL syntax and host features. It does not consume page text, DNS/TLS data, redirect behavior, reputation or evidence-graph structure. Its advisory does not add heuristic points or change an INCONCLUSIVE result.")
    else:
        body(doc,"This baseline snapshot contains no Random Forest, labeled-dataset experiment or rendered-browser collector. Its score is a configured heuristic, not a learned probability.")
    heading(doc,'1.5 Expected outcomes',2)
    rows=[('Investigation record','A persisted case with structured observations and explicit collection states.'),('Analyst review','An explainable rule breakdown, evidence graph and timeline.'),('Report','A paginated PDF and local exports consistent with stored data.'),('Academic evaluation','Controlled test evidence with limitations stated; no unsupported live accuracy claim.')]
    add_table(doc,['Outcome','Expected result'],rows,widths=[1.65,5.0],font_size=8.7)


def add_chapter_2(doc,current):
    add_cover_chapter(doc,'2. Literature Review and Background Study')
    heading(doc,'2.1 Prior approaches',2)
    body(doc,"The supplied paper surveys several families of phishing detection. URL-only systems use lexical and host features to recognize suspicious strings; content systems add page text, DOM and form features; visual systems compare site appearance or infer the brand shown. Each family can help identify suspicious cases, but a classification output alone may not preserve the observations an investigator needs to explain why a case was raised.")
    body(doc,"Representative examples discussed in the supplied paper include CANTINA and CANTINA+ for content and feature-based detection, URLNet for learned URL representations, and visual or brand-oriented systems such as DeltaPhish and Phishpedia. These systems are relevant background, not direct competitors measured in this project. The project has not reproduced their datasets or experimental protocols.")
    heading(doc,'2.2 Evidence-first forensic gap',2)
    body(doc,"PhishTrace takes an investigation-oriented approach. It stores technical facts as evidence records, ties rule hits to supporting evidence, and derives a score, graph, timeline and PDF from that case data. This design is intended to make findings reviewable and to distinguish an observed negative result from an unavailable collection stage.")
    heading(doc,'2.3 Comparison of approaches',2)
    rows=[('Lexical URL detector','URL tokens and host structure','Often produces a class or probability','Can miss ordinary-looking links and does not itself create a forensic record'),('Page/content detector','HTML, DOM, forms or text','Adds page context','Content may be blocked, cloaked or unavailable'),('Visual/brand detector','Rendered appearance, logo or similarity','Can reason about the brand shown','Requires suitable image/model data and still needs evidence retention'),('PhishTrace baseline','URL, DNS/TLS, redirects, static HTML','Evidence-linked heuristic score, graph, timeline, PDF','No ML, no rendered browser; small controlled evaluation only'),('PhishTrace current','Previous evidence collectors plus routed Chromium and separate URL-only Random Forest advisory','Evidence outputs plus a binary URL-pattern hint','Model is URL-only; latest browser/UI tests are incomplete')]
    add_table(doc,['Approach','Main input','Strength','Limit relevant to this project'],rows,widths=[1.4,1.6,1.8,1.85],font_size=7.7)
    heading(doc,'2.4 Dataset and model context',2)
    if current:
        body(doc,"The later dataset experiment adds a lightweight Random Forest URL classifier because analysts reported that many retired scam URLs yield incomplete network collection. The model can still assess URL structure when a target no longer resolves. It does not replace the forensic status: the UI keeps the model advisory separate, and a dead target may remain INCONCLUSIVE.")
        body(doc,"The PhiUSIIL source includes page-derived variables. Those variables were deliberately excluded; the experiment recomputed a shared 19-feature URL vector from the URL so training and runtime inference use the same feature definitions. UCI’s source labels are reversed for internal consistency: UCI label 1 is legitimate and 0 is phishing; the internal model label is 1 for phishing.")
    else:
        body(doc,"The baseline research paper makes no broad detection-accuracy claim and did not include a labeled corpus. It states that rule weights were hand-set and not calibrated. No Random Forest was present in this archived version.")
    heading(doc,'2.5 Practical and research gap',2)
    body(doc,"The practical gap is the space between an alert and an explainable case record. PhishTrace addresses that gap by collecting observations, preserving unavailable states and relating evidence. The remaining research gap is independent validation on representative, time-separated data, including compromised legitimate domains, legitimate authentication flows and new phishing campaigns. A single dataset split does not answer those questions.")


def add_chapter_3(doc,current):
    add_cover_chapter(doc,'3. Subject-wise Integration')
    body(doc,"The project combines web application development, network security, databases, digital forensics, software testing and (in the current version) machine learning. The table maps concepts to concrete implementation artifacts. Formal course-code and Skill-NOS identifiers were not supplied, so none are invented here.")
    rows=[('Web application engineering','Flask routes, Jinja templates, request validation, CSRF controls and local launch scripts.'),('Computer networks and cybersecurity','DNS, TLS, HTTP redirects, public-address validation, DNS-pinned requests, request limits and SSRF controls.'),('Database systems','SQLite schema, JSON investigation snapshot, parameterized queries, additive migrations and case history.'),('Digital forensics','Evidence IDs, collector/source/timestamp/status, artifact hashes, linked integrity records, graph, timeline and PDF export.'),('Software engineering and QA','Modular collectors, configurable rules, controlled fixtures, unit/integration tests, regression cases and release documentation.'),('Machine learning (current only)','URL-only feature extraction, domain-grouped train/validation/test split, Random Forest training and metrics; advisory separated from rule score.')]
    add_table(doc,['Subject / skill area','Project application'],rows,widths=[2.0,4.65],font_size=8.4)
    heading(doc,'3.1 Skill and occupational learning outcomes',2)
    body(doc,"The applied skills include requirements analysis, secure input handling, safe network collection, evidence documentation, database design, test planning, statistical evaluation and technical reporting. The report leaves the institution’s official Skill-NOS mapping code as a faculty-supplied item; the available source material does not provide a verified code catalogue.")
    add_table(doc,['Skill concept','Evidence in project','Official NOS identifier'],[
        ('Secure web application development','Flask routes, Jinja escaping, CSRF and local-only operating guidance','[Insert approved identifier if required]'),
        ('Network security analysis','URL, DNS/TLS, redirect and SSRF-safe collection modules','[Insert approved identifier if required]'),
        ('Digital evidence handling','Evidence records, provenance, hashes, graph, timeline and report','[Insert approved identifier if required]'),
        ('Data science and model validation (current version)','Grouped dataset preparation, Random Forest, holdout metrics and limitations','[Insert approved identifier if required]')],widths=[1.8,3.35,1.5],font_size=8)
    heading(doc,'3.2 Team contribution note',2)
    body(doc,"The project paper identifies the student team as Geet Jain, Saad S, Saqib Javeed and Shrawani Dongre, with Prof. Pallavi Shingade as project guide. The report does not assign individual code ownership because a verified contribution log was not provided. The team should add an approved contribution statement before submission if required by the department.")


def add_chapter_4(doc,current,arch,flow,conf):
    add_cover_chapter(doc,'4. System Design and Methodology')
    heading(doc,'4.1 Functional requirements',2)
    rows=[('FR-1','Accept one HTTP/HTTPS URL and normalize it for analysis.'),('FR-2','Inspect hostname and URL indicators, including IDNA/Punycode and selected suspicious structure.'),('FR-3','Validate public destinations and record bounded DNS/TLS and redirect outcomes.'),('FR-4','Extract page/form/resource information; current source also provides routed rendered-page inspection.'),('FR-5','Persist evidence, status, rule hits and timestamps in SQLite.'),('FR-6','Produce graph, timeline, PDF and structured JSON/CSV exports.'),('FR-7','Current version only: emit a separate local URL-model advisory.')]
    add_table(doc,['ID','Requirement'],rows,widths=[.7,5.95],font_size=8.7)
    heading(doc,'4.2 Non-functional and safety requirements',2)
    body(doc,"The collectors use time, redirect, request-count and response-size limits. Private, loopback, link-local and reserved addresses are blocked; the safe network layer validates and pins approved destinations and rechecks redirects. Browser requests are intercepted through the safe fetcher, forms are not submitted, credentials are not entered, and downloads are disabled. The application is for one trusted local operator and lacks a production authentication and authorization model.")
    heading(doc,'4.3 Architecture',2)
    body(doc,"The baseline architecture routes analyst input through Flask to URL analysis and a safety gateway. Domain, redirect and static-page collectors write evidence; the rule engine and graph/timeline/report components consume the case record. The current version adds a separately loaded local model and a rendered Chromium collector while preserving the evidence-backed score as a separate decision path.")
    image(doc,arch,6.35,'Figure 1. '+('Current PhishTrace 2.0 architecture. The URL model is advisory and does not feed rule points.' if current else 'Archived baseline architecture. The page collector parses static HTML and does not execute JavaScript.'))
    image(doc,flow,6.35,'Figure 2. '+('Current investigation workflow. Missing core collection remains explicit.' if current else 'Baseline investigation workflow.'))
    heading(doc,'4.4 Data and evidence model',2)
    if current:
        body(doc,"The current database uses schema version 4 and additive migrations. A canonical JSON case snapshot is retained alongside queryable investigation, evidence, timeline, artifact, report and integrity records. Evidence includes an identifier, collector, observation, severity, collection timestamp/status, source information and related evidence references. SHA-256 digests cover exact screenshot bytes, exact final PDF bytes and canonicalized evidence records in a local linked log. These digests support tamper detection relative to stored values; they do not establish a legal chain of custody.")
        rows=[('Investigation','Case ID, URLs, state, timestamps, risk result, canonical JSON snapshot'),('Evidence','ID, type, collector, finding, severity, status, timestamp, source, related IDs'),('Timeline','UTC time, event type/category/severity, description, evidence IDs'),('Artifact/report','Artifact path, digest, byte size, generated time and verification status'),('Integrity log','Ordered record digest and previous-link digest, stored locally')]
    else:
        body(doc,"The baseline SQLite schema stores investigations and structured evidence and includes relational tables for redirects, observations, DNS, certificates, webpage findings, timeline events and report metadata. The case JSON snapshot supports detailed rendering; schema versioning and additive migrations preserve older records. Later version-4 provenance and integrity additions are not part of this archived snapshot.")
        rows=[('Investigations','Case ID, submitted/normalized/final URL, status, timestamps, score and result JSON'),('Evidence','ID, investigation, type, finding, source module, time, severity and details'),('Network records','Redirect events, observations, DNS and certificate observations'),('Page and timeline','Webpage findings and chronological analysis events'),('Report metadata','PDF path, SHA-256 digest and generated time')]
    add_table(doc,['Entity','Stored information'],rows,widths=[1.55,5.1],font_size=8.4)
    heading(doc,'4.5 Risk and model method',2)
    body(doc,"The heuristic score is R = min(100, sum of distinct fired rule weights). Current defaults use configurable warning thresholds of 20 and 60; a HIGH RISK category also requires positive contributions from at least two signal families. Incomplete required core inspection produces INCONCLUSIVE. The score is a point total, not a probability.")
    if current:
        body(doc,"The Random Forest is a separate URL-only model. The dataset pipeline extracts 19 syntactic features, creates stratified groups by Public Suffix List registered domain, and partitions rows into train, validation and final test using seed 2026. A decision threshold was selected on validation with a maximum false-positive rate target of 5%; the final test was not used for model selection or threshold calibration. The model’s decision threshold is not calibrated as a probability.")
    else:
        body(doc,"The baseline contains only the transparent heuristic rule engine. Rule contributions are deduplicated per investigation, and the score is bounded at 100. There is no learned classifier, training corpus, ML feature pipeline or model performance result in this snapshot.")
    heading(doc,'4.6 Tools and environment',2)
    rows=[('Languages / web','Python; Flask and Jinja; HTML, CSS and JavaScript'),('Storage / reporting','SQLite; ReportLab PDF; SHA-256 digests'),('Analysis / graphs','Python URL/DNS/TLS/HTTP modules; NetworkX and SVG graph'),('Current only','Playwright/Chromium routed through safe request broker; scikit-learn Random Forest'),('Recorded test host','Windows 10, Python 3.11.9, 12 logical CPUs, 15.36 GiB RAM (local benchmark record)')]
    add_table(doc,['Area','Tools'],rows,widths=[1.65,5.0],font_size=8.5)
    heading(doc,'4.7 Design decisions and justification',2)
    body(doc,"Flask and SQLite keep the demonstration lightweight and easy to run locally. The evidence-first architecture separates collection from scoring and reporting. The public-IP gate and DNS pinning reduce SSRF and rebinding risk. Explicit unavailable states avoid false safety conclusions. In the current version the model remains a local advisory instead of being merged into the risk score, preserving the distinction between a URL-pattern prediction and evidence about the destination.")


def add_chapter_5(doc,current,arch,flow,oldshot,ui):
    add_cover_chapter(doc,'5. Implementation and Development')
    heading(doc,'5.1 Module-wise implementation',2)
    if current:
        rows=[('URL analysis','url_analyzer.py, registered_domain.py','Parse, normalize, IDNA/PSL checks and explainable indicators.'),('Network / domain','safe_network.py, domain_analyzer.py, redirect_analyzer.py','Public-address validation, pinned bounded requests, DNS/TLS and redirect evidence.'),('Page inspection','webpage_analyzer.py, browser_inspector.py','Static extraction plus routed, fresh-context rendered Chromium inspection.'),('Evidence / risk','evidence_manager.py, risk_engine.py, risk_rules.json','Structured evidence and configurable, distinct-rule scoring.'),('Correlation / storage','graph_builder.py, timeline_builder.py, database/db.py','Evidence-linked graph, chronology and additive SQLite migrations.'),('Reporting / integrity','report_generator.py, evidence_integrity.py, forensic_records.py','PDF, exports, artifact digests and local integrity chain.'),('ML advisory','url_features.py, ml_assessor.py, evaluation/','Shared URL feature extraction, hash-verified Random Forest artifact and local binary advisory.'),('Interface','templates/, static/css/app.css, static/js/ui-effects.js','Flask views with green terminal styling, code rain and interaction animations.')]
    else:
        rows=[('URL analysis','url_analyzer.py','Parse/normalize URL and compute URL-structure indicators.'),('Network / domain','safe_network.py, domain_analyzer.py, redirect_analyzer.py','Validate public addresses; bounded pinned HTTP; DNS/TLS and redirects.'),('Page extraction','webpage_analyzer.py','Parse static HTML without running scripts or rendering dynamic content.'),('Evidence / risk','evidence_manager.py, risk_engine.py','Store findings and calculate a transparent heuristic score.'),('Correlation','graph_builder.py, timeline events','Construct an evidence graph and UTC collection sequence.'),('Storage / reporting','database/db.py, report_generator.py','Persist cases in SQLite and produce a paginated hashed PDF.'),('Interface','templates/, static/css/app.css, static/js/graph.js','Navy local workbench with case views and interactive evidence graph.')]
    add_table(doc,['Module group','Files','Responsibility'],rows,widths=[1.25,2.55,2.85],font_size=7.8)
    heading(doc,'5.2 Collection and evidence flow',2)
    body(doc,"The route validates the submitted URL, creates the investigation context, calls the configured collectors within their safety bounds, constructs evidence records, and passes stored case facts to risk assessment and reporting. Collector status is preserved so failed, skipped, blocked and unavailable stages remain visible. The report and export layers consume stored investigation data rather than inventing unsupported observations.")
    heading(doc,'5.3 Interface and user interaction',2)
    if current:
        body(doc,"The current interface replaces the earlier subdued navy workbench with a green phosphor terminal theme. Shared CSS applies the palette, scanline overlay, dark panels and code rain; JavaScript adds click-point pulses, control ripples, a local module transition, focus/typing glow, scroll progress, panel reveal and disclosure opening effects. Dashboard cards use pointer-driven tilt only on fine-pointer devices. Reduced-motion preference disables continuous motion and tilt. No new runtime package was added.")
        image(doc,ui,6.2,'Figure 3. Implemented interaction effects shown as a source-derived schematic; this is not a live browser screenshot.')
        body(doc,"A browser screenshot of the latest green interface was not available in the verification environment. Flask route and asset smoke checks passed, but Chromium startup stalled in the browser test run; therefore the report does not present an older dashboard capture as if it showed the current UI.")
    else:
        body(doc,"The archived UI is a responsive dark navy operations dashboard with a fixed left navigation rail, metric cards, assessment distribution, collection state and a recent-case table. It includes intake, case, history, evidence, reports and methodology pages. The graph supports mouse and keyboard interaction. It does not include the later green terminal palette, code rain, typing glow, global click pulse, animated navigation overlay or the Random Forest advisory.")
        image(doc,oldshot,6.3,'Figure 3. Archived baseline dashboard screenshot from the October 2026 project backup; the empty case archive is shown.')
    heading(doc,'5.4 Dataset preparation and model integration' if current else '5.4 Baseline scoring and implementation choices',2)
    if current:
        body(doc,"The user-supplied PhishTank export contains 69,037 rows; only verified-online records are accepted as phishing examples. The supplied PhiUSIIL CSV contains 235,795 rows and source labels that must be inverted to match the internal convention. After normalization, duplicate/conflict exclusion and invalid URL rejection, 301,272 rows remained: 166,426 phishing and 134,846 legitimate. The raw listed URLs were not visited during dataset preparation.")
        body(doc,"The Random Forest has 100 trees, maximum depth 16, minimum leaf size 2, balanced class weights and four workers. It is loaded locally and integrity-checked against its model card. Its output is written as one model-assessment evidence item and shown separately from the risk score; the model never adds points and a negative result is not a safety finding.")
    else:
        body(doc,"The baseline risk engine applies configurable weighted indicators to URL and collected page/network observations. A rule fires at most once and the score is capped at 100. The high-risk band requires both the numeric threshold and signals from at least two families. Core inspection failure retains observed points but prevents a final LOW, SUSPICIOUS or HIGH band and results in INCONCLUSIVE.")
        body(doc,"The source snapshot shows deliberate safety choices: no form submission, credential entry, executable download or active script execution. Remote webpage rendering was omitted because the runtime did not provide an isolated browser/network egress boundary at that stage.")
    heading(doc,'5.5 Versioning and implementation evidence',2)
    if current:
        rows=[('Archived baseline','RAR project backup created 9 Oct 2026; navy UI, static page parser, no Random Forest.'),('Current release identifier','2.0.0-demo; current UI code includes terminal effects; local model artifact and card are present.'),('Dataset artifacts','Prepared corpus, source manifest, grouped splits, metrics, model card and joblib candidate under evaluation/.'),('Prior functional E2E','20 Nov controlled local fixture passed with separate model advisory; this preceded the green terminal UI refresh.'),('Latest green UI verification','105 non-browser tests passed, two optional PDF checks skipped; browser suite stalled at Chromium startup.')]
    else:
        rows=[('Archived snapshot','PhishTrace_original_backup.rar; source archive dated 9 Oct 2026.'),('Review-II status record','61 passing automated tests and controlled UI/browser E2E reported on 9 Oct 2026.'),('Controlled local case','26 evidence records, 8 graph nodes, 7 graph edges, 7 timeline events; heuristic result 37 points and INCONCLUSIVE.'),('Baseline feature inventory','Static webpage parsing, no trained model, no Playwright rendered-page inspection.')]
    add_table(doc,['Evidence item','Record'],rows,widths=[1.75,4.9],font_size=8.2)
    heading(doc,'5.6 Challenges and modifications',2)
    body(doc,"The project must balance detection usefulness with safe collection. Dead domains and incomplete pages are common in old link investigations; missing network evidence cannot be converted to a clean verdict. The current URL-only advisory adds an independent source of pattern information without pretending to be a probability or changing forensic risk. The new UI adds motion while honoring reduced-motion settings and preserving ordinary form and navigation behavior. Current browser validation remains an explicit limitation.")


def add_chapter_6(doc,current,conf):
    add_cover_chapter(doc,'6. Testing, Results and Discussion')
    heading(doc,'6.1 Test plan',2)
    body(doc,"Testing uses unit, Flask-route, persistence, PDF and controlled-fixture checks. The target URLs in tests are synthetic local fixtures; no active phishing site was visited for the report. The principal test families cover URL parsing and Unicode, public-destination policy, DNS/TLS unavailable states, redirects and loops, static/rendered page extraction, evidence references, risk score boundaries, database migrations, graph/timeline links and PDF integrity.")
    heading(doc,'6.2 Verification summary',2)
    if current:
        rows=[('Current green UI code, non-browser test run','105 passed, 2 skipped in 27.48 s','The entire browser-inspector test module was excluded from this run.'),('Latest full-suite attempt','Stopped at first Chromium inspector test','The first browser test did not return; five browser-inspection tests remain unverified for this revision.'),('HTML and static route smoke checks','200 for /, /new, /history, /evidence, /reports, /about, CSS and JS','Flask test client; route and asset response only, not browser rendering.'),('JavaScript syntax check','Passed','Node syntax check; does not verify visual/interaction behavior.'),('Controlled E2E with model advisory (pre-green UI)','Passed on a local synthetic fixture','Model advisory was present; rule score remained 8 and risk remained INCONCLUSIVE; not a test of latest animated UI.'),('PDF optional text checks','2 skipped in non-browser run','Require optional Poppler pdftotext.')]
    else:
        rows=[('Historical archived suite record','61 passed','Recorded in the archived Progress Review-II implementation-status document.'),('Fresh archived-suite rerun in this environment','59 passed, 2 failed in 17.65 s','Both failures occurred because pdftotext was not available to two PDF text-layout tests; PDF generator and other tests passed.'),('Controlled UI/browser E2E record','Passed, historical controlled run','Loopback fixture only: two HTTP requests, one followed 302, no DNS queries or external browser requests.'),('Synthetic controlled result','37 heuristic points; INCONCLUSIVE','26 evidence rows, 8 graph nodes, 7 graph edges and 7 timeline events; the page collector was incomplete.'),('Active phishing sites','Not visited','All exercised targets in this record are controlled fixtures.')]
    add_table(doc,['Check','Result','Interpretation'],rows,widths=[1.8,1.85,3.0],font_size=7.8)
    heading(doc,'6.3 Dataset evaluation' if current else '6.3 Controlled results',2)
    if current:
        body(doc,"The saved model artifact was refit on training plus validation data after selecting the decision threshold on validation. The final test partition was kept out of fitting and threshold selection. Domain groups are disjoint across partitions, reducing leakage from repeated URLs on the same registered domain. The split is not time-based; dataset-source and labeling shift remain important.")
        rows=[('Accuracy','97.07%','Overall correct classifications.'),('Precision','96.74%','Among URLs flagged phishing-like, fraction labeled phishing.'),('Recall','98.01%','Fraction of labeled phishing URLs flagged.'),('F1','97.37%','Harmonic mean of precision and recall.'),('False-positive rate','4.08%','Benign URLs predicted phishing-like.'),('False-negative rate','1.99%','Phishing URLs predicted non-phishing-like.'),('ROC-AUC / PR-AUC','0.9928 / 0.9957','Ranking metrics on the grouped final holdout.')]
        add_table(doc,['Metric','Final holdout','Meaning'],rows,widths=[1.55,1.3,3.8],font_size=8.3)
        image(doc,conf,6.0,'Figure 4. Final holdout confusion matrix. The dataset is domain-grouped but not time-separated.')
        body(doc,"The holdout contains 25,868 true negatives, 1,101 false positives, 664 false negatives and 32,621 true positives. Source-specific testing shows 98.02% recall on the PhishTank phishing-only subset; because that subset has no benign examples, its false-positive rate, two-class accuracy, ROC-AUC and PR-AUC are undefined. On the UCI subset, measured accuracy was 96.76%, recall 97.99% and false-positive rate 4.08%.")
        body(doc,"The model’s 0.2180 Random Forest vote threshold is a decision threshold, not a calibrated probability. The overall test set comes from the supplied datasets and does not prove performance on future campaigns. The model is not a forensic detector of page behavior; it uses URL syntax only.")
        heading(doc,'6.4 Local performance sample',2)
        rows=[('End-to-end controlled fixture','16.88 s','15.19–19.20 s'),('POST through investigation page','3.21 s','2.41–6.09 s'),('Playwright + Chromium cold start','0.47 s','0.45–0.49 s'),('PDF generation','0.75 s','0.70–0.84 s'),('Ten DB reads, per-read average','0.0106 s','0.0100–0.0117 s'),('Peak process-tree RSS','1,029 MiB','1,015–1,041 MiB')]
        add_table(doc,['Measure','Average','Min–max'],rows,widths=[2.6,1.6,2.45],font_size=8.2)
        body(doc,"These five-run measurements used the local fixture, Windows 10, Python 3.11.9, 12 logical CPUs and 15.36 GiB RAM. They include the model and Chromium in the measured process tree but were collected before the latest green UI refresh. They are a local sample, not a performance guarantee; no original-version comparison or hard OS resource cap is available.")
    else:
        body(doc,"The archived controlled fixture exercised URL intake, a loopback HTTP redirect, static extraction, evidence generation, risk assessment, graph/timeline creation and PDF download. Its synthetic page produced password, external form and external script signals. These observations led to 37 heuristic points, but the final band remained INCONCLUSIVE because inspection was incomplete. The test demonstrates that partial evidence is reported as incomplete rather than being mislabeled safe; it is not empirical phishing accuracy.")
        rows=[('Network safety','Public-IP validation and pinned request logic; private/loopback destinations blocked.'),('Redirect handling','Bounded hops, loop/limit outcomes and per-hop destination revalidation tested.'),('HTML extraction','Static title, text, form fields, links, scripts and malformed references tested.'),('Persistence and reporting','SQLite reopen/migration, evidence references, paginated PDF and checksum tests reported.'),('Browser rendering','Not implemented in this snapshot; no JavaScript execution or rendered screenshot.')]
        add_table(doc,['Test family','Outcome recorded'],rows,widths=[1.8,4.85],font_size=8.4)
    heading(doc,'6.5 Comparison against objectives',2)
    if current:
        rows=[('URL analysis','Implemented','Shared URL feature extractor and rule observations; ML uses the same 19 URL features.'),('Domain/DNS/TLS and redirects','Implemented with bounded collectors','Latest complete run covers controlled fixtures; live internet reliability is not claimed.'),('Page analysis','Static plus rendered collector in source','Current browser tests are blocked; latest rendered behavior is unverified here.'),('Evidence, risk and reporting','Implemented; score remains independent of ML','Tested in non-browser suite and earlier controlled E2E; latest full browser suite incomplete.'),('Random Forest effectiveness','Evaluated on supplied corpus','Strong grouped-holdout metrics; no temporal/live generalization claim.'),('Green terminal UI','Implemented in shared CSS/JS','Routes and assets return 200; browser visual interaction test pending.')]
    else:
        rows=[('URL analysis','Implemented in archived snapshot','No trained model or corpus benchmark.'),('Domain and DNS/TLS','Implemented but only partially validated','Prior record marked live authoritative DNS and successful trusted TLS as untested.'),('Redirect safety','Implemented and controlled-test verified','No external live target visited.'),('Page analysis','Static HTML only','No rendered-browser or dynamic JavaScript analysis.'),('Evidence/correlation/reporting','Implemented within stated scope','SQLite, graph, timeline, PDF and local digests.'),('Accuracy','Not measured','No labeled real-world corpus in this snapshot.')]
    add_table(doc,['Objective area','Assessment','Evidence / limitation'],rows,widths=[1.55,1.65,3.45],font_size=7.8)
    heading(doc,'6.6 Limitations and interpretation',2)
    if current:
        body(doc,"The 97.07% accuracy is a dataset benchmark, not a deployment guarantee. PhishTank is phishing-positive only in the evaluated subset, the UCI source contributes both classes, and no independent temporal holdout was possible. The classifier may learn source-specific URL patterns. The app remains vulnerable to false negatives and false positives and should be used as analyst support.")
        body(doc,"The latest Chromium test run did not complete, so the green UI’s full click/typing/scroll animations have not been visually verified in a browser in this environment. Route and asset checks are narrower evidence. Optional external intelligence was not enabled for these tests. No production security certification is claimed; authentication, authorization, per-user rate limiting and OS-enforced resource/egress containment are absent.")
    else:
        body(doc,"The baseline was tested with local fixtures and mocks, not with active malicious sites or a statistically representative URL corpus. The 61-pass historical result is a verification record, not proof that every possible operation works. The fresh archived rerun had two environment-limited PDF text-check failures because pdftotext was unavailable. The baseline has no accuracy, precision, recall or false-positive measurements.")


def add_chapter_7(doc,current):
    add_cover_chapter(doc,'7. Conclusion and Future Scope')
    if current:
        body(doc,"The current PhishTrace build combines an evidence-first Flask/SQLite investigation workflow with a separately reported URL-only Random Forest advisory and a green terminal-style interface. The experiment produced strong domain-grouped results on the supplied holdout, while the software preserves collection completeness and does not treat the model output as proof. The evidence graph, timeline and PDF remain based on investigation records.")
        body(doc,"The current release is suitable for a controlled academic demonstration, with a clear verification caveat: the latest terminal UI revision has not completed Chromium browser testing in this environment. The project should not be described as production-ready or as guaranteeing accurate phishing classification.")
        heading(doc,'7.1 Future scope',2)
        for item in [
            'Resolve Chromium startup in the controlled test environment, then run the full browser-inspector suite and capture current desktop/mobile UI screenshots.',
            'Build a time-separated and source-balanced evaluation with independently labeled benign, phishing, compromised legitimate, shortener and legitimate login examples.',
            'Recalibrate thresholds on training/validation data only and keep an untouched future test period.',
            'Evaluate URL advisory false positives on current legitimate authentication and identity-provider flows.',
            'Add OS-enforced browser egress, CPU and memory controls before any untrusted multi-user deployment.',
            'Integrate verified institution Skill-NOS identifiers and final student/guide signatures into the academic report.'
        ]: bullet(doc,item)
    else:
        body(doc,"The October baseline demonstrates the main forensic workflow: parse a URL, collect bounded technical facts, preserve evidence, calculate an explainable rule score, and produce graph, timeline and PDF views. It intentionally has no Random Forest and no rendered-browser collector. Its controlled local test shows that incomplete inspection remains INCONCLUSIVE rather than becoming a clean safety verdict.")
        heading(doc,'7.1 Future scope',2)
        for item in [
            'Add controlled rendered-page inspection only behind a verified request broker and isolation boundary.',
            'Build a licensed, representative and time-separated dataset before making any accuracy claim or changing rule weights.',
            'Add stronger domain-age and threat-intelligence context only with transparent provenance and explicit target-sharing consent.',
            'Improve formal database/report cross-view checks and maintain independent evidence integrity manifests.',
            'Continue responsive accessibility and interface improvements after the evidence and safety behavior are stable.'
        ]: bullet(doc,item)


def add_chapter_8(doc,current):
    add_cover_chapter(doc,'8. References')
    refs=[
        '[1] G. Jain, S. Saad, S. Javeed, S. Dongre and P. Shingade, “PhishTrace: A Lightweight Forensic Analyzer for Suspicious URLs,” project research manuscript supplied with the project, 2026.',
        '[2] A. Prasad and S. Chandra, “PhiUSIIL Phishing URL (Website) [Dataset],” UCI Machine Learning Repository, 2024. DOI: 10.1016/j.cose.2023.103545. License: CC BY 4.0. https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset (accessed 21 Nov 2026).',
        '[3] PhishTank, “Verified Online Phishing URL export,” user-supplied local CSV snapshot. Row-level submission dates are retained in the project manifest. Redistribution terms were not independently verified; this report does not redistribute the source CSV.',
        '[4] Flask Project, “Flask Documentation 3.1.x.” https://flask.palletsprojects.com/en/stable/ (accessed 21 Nov 2026).',
        '[5] Microsoft, “Playwright for Python: Installation and documentation.” https://playwright.dev/python/docs/intro (accessed 21 Nov 2026).',
        '[6] SQLite Project, “SQLite Documentation.” https://www.sqlite.org/docs.html (accessed 21 Nov 2026).',
        '[7] Mozilla Foundation, “Public Suffix List.” https://publicsuffix.org/list/ (accessed 21 Nov 2026).',
        '[8] scikit-learn developers, “RandomForestClassifier API Reference.” https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html (accessed 21 Nov 2026).',
        '[9] PhishTrace, “Phase 0 Technical Audit,” archived project record, E:\\PT\\PhishTrace_Phase0_Technical_Audit.md.',
        '[10] PhishTrace, “Progress Review-II Implementation Status and Controlled E2E Artifacts,” archived project backup dated 9 Oct 2026.',
        '[11] PhishTrace, “Random Forest Dataset and Evaluation Report,” docs/ml-model-evaluation.md, current project record (current-version report only).',
        '[12] Institutional document, “Semester Integrated Project Report format,” one-page outline supplied for this report, accessed 21 Nov 2026.'
    ]
    for ref in refs:
        p=doc.add_paragraph(); p.paragraph_format.left_indent=Inches(.28); p.paragraph_format.first_line_indent=Inches(-.28); p.paragraph_format.space_after=Pt(7); p.paragraph_format.line_spacing=1.08
        run_format(p.add_run(ref),size=8.8,color=INK)
    if current:
        heading(doc,'Report data provenance',2)
        body(doc,"The model dataset hash, row counts, split identities, model artifact hash, threshold and source-specific metrics are recorded in evaluation/data/user_contributed_2026-11/manifest.json and evaluation/results/user_contributed_2026-11-final/. The original source URLs were not visited during local dataset preparation.")


def build(current: bool, toc_pages=None):
    version_label='Current version: Random Forest advisory and green terminal UI' if current else 'Earlier version: no Random Forest and archived navy UI'
    abstract=NEW_ABSTRACT if current else OLD_ABSTRACT
    doc=setup_doc(version_label,current)
    front_matter(doc,version_label,abstract,current)
    arch=ASSETS/('architecture_current.png' if current else 'architecture_earlier.png')
    flow=ASSETS/('workflow_current.png' if current else 'workflow_earlier.png')
    ui=ASSETS/'terminal_ui_effects.png'; conf=ASSETS/'confusion_matrix.png'
    make_architecture(current,arch); make_workflow(flow,current); make_ui_effects(ui); make_confusion(conf)
    oldshot=OLD/'review_ii'/'screenshots'/'01-dashboard.png'
    add_chapter_1(doc,current); add_chapter_2(doc,current); add_chapter_3(doc,current)
    add_chapter_4(doc,current,arch,flow,conf); add_chapter_5(doc,current,arch,flow,oldshot,ui)
    add_chapter_6(doc,current,conf); add_chapter_7(doc,current); add_chapter_8(doc,current)
    filename='PhishTrace_Project_Report_Current_RF_Terminal_UI.docx' if current else 'PhishTrace_Project_Report_Earlier_No_RF_Navy_UI.docx'
    out=OUT/filename; doc.save(out); return out


if __name__=='__main__':
    print(build(False))
    print(build(True))



