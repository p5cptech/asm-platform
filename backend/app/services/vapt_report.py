# -*- coding: utf-8 -*-
import os
import textwrap
import re
from datetime import datetime
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib.enums import TA_LEFT, TA_CENTER
from reportlab.pdfgen import canvas
from reportlab.lib.utils import ImageReader
from reportlab.platypus import (
    BaseDocTemplate, PageTemplate, Frame, NextPageTemplate, PageBreak,
    Paragraph, Spacer, Table, TableStyle, Image, KeepTogether,
    ListFlowable, ListItem, HRFlowable
)
from PIL import Image as PILImage

PAGE_W, PAGE_H = A4
MARGIN = 20 * mm
CONTENT_W = PAGE_W - 2 * MARGIN
LOGO_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          '..', 'assets', 'adr-logo.png')
NAVY = colors.HexColor('#101820')
NAVY_2 = colors.HexColor('#182530')
ACCENT = colors.HexColor('#0F8F82')
INK = colors.HexColor('#1B2027')
INK_MUTED = colors.HexColor('#5B6470')
PAPER = colors.HexColor('#F7F5F0')
LINE = colors.HexColor('#DAD5C8')
LINE_SOFT = colors.HexColor('#E4DFD3')
TAG_BG = colors.HexColor('#EFEBE1')
WHITE = colors.white
RED = colors.HexColor('#E11B22')
RED_DARK = colors.HexColor('#B3141A')
SEVERITY = {
    'critical': {'label': 'CRITICAL', 'color': colors.HexColor('#C7373D')},
    'high':     {'label': 'HIGH',     'color': colors.HexColor('#D9722C')},
    'medium':   {'label': 'MEDIUM',   'color': colors.HexColor('#C7A320')},
    'low':      {'label': 'LOW',      'color': colors.HexColor('#3A78B5')},
    'info':     {'label': 'INFO',     'color': colors.HexColor('#6B7785')},
}
SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']
REPORT_META = {}

def esc(text):
    if text is None: text = ''
    return escape(str(text)).replace('\n', '<br/>')

def fmt_date(value):
    if not value: return '—'
    try:
        dt = datetime.strptime(value, '%Y-%m-%d')
        bulan = ['Januari', 'Februari', 'Maret', 'April', 'Mei', 'Juni', 'Juli',
                 'Agustus', 'September', 'Oktober', 'November', 'Desember']
        return f"{dt.day} {bulan[dt.month - 1]} {dt.year}"
    except Exception:
        return value

def lines_to_bullets(text):
    return [l.strip() for l in (text or '').split('\n') if l.strip()]

def clean_and_split_lines(text):
    """Membersihkan teks dari format awalan apapun agar seragam."""
    lines = [l.strip() for l in (text or '').split('\n') if l.strip()]
    cleaned = []
    for line in lines:
        clean_text = re.sub(r'^([A-Za-z0-9]+[**\\.\\)**]|[**\-\\***])\s*', '', line)
        cleaned.append(clean_text)
    return cleaned

def severity_badge(sev_key, styles):
    meta = SEVERITY.get(sev_key, SEVERITY['info'])
    t = Table([[Paragraph(f"<b>{meta['label']}</b>", styles['BadgeText'])]], colWidths=[26 * mm])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), meta['color']),
        ('TEXTCOLOR', (0, 0), (-1, -1), WHITE),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
    ]))
    return t

def scaled_image(path, max_w, max_h):
    try:
        with PILImage.open(path) as im:
            iw, ih = im.size
    except Exception:
        return None
    ratio = min(max_w / iw, max_h / ih, 1.0)
    w, h = iw * ratio, ih * ratio
    img = Image(path, width=w, height=h)
    img.hAlign = 'CENTER'
    return img

def load_logo_transparent(path, white_threshold=240):
    try:
        im = PILImage.open(path).convert('RGBA')
    except Exception:
        return None
    pixels = im.getdata()
    new_pixels = []
    for r, g, b, a in pixels:
        if r >= white_threshold and g >= white_threshold and b >= white_threshold:
            new_pixels.append((r, g, b, 0))
        else:
            new_pixels.append((r, g, b, a))
    im.putdata(new_pixels)
    return ImageReader(im), im.size[0], im.size[1]

def build_styles():
    ss = getSampleStyleSheet()
    ss.add(ParagraphStyle('SectionHeading', parent=ss['Heading1'], fontName='Helvetica-Bold', fontSize=13, leading=16, textColor=ACCENT, spaceBefore=6, spaceAfter=10))
    ss.add(ParagraphStyle('FindingHeading', parent=ss['Heading2'], fontName='Helvetica-Bold', fontSize=12, leading=15, textColor=INK, spaceBefore=4, spaceAfter=6))
    ss.add(ParagraphStyle('SubLabel', parent=ss['Normal'], fontName='Helvetica-Bold', fontSize=9, leading=12, textColor=INK, spaceBefore=8, spaceAfter=3, letterSpacing=0.5))
    ss.add(ParagraphStyle('Body', parent=ss['Normal'], fontName='Helvetica', fontSize=9.7, leading=14.5, textColor=INK))
    ss.add(ParagraphStyle('BodyMuted', parent=ss['Normal'], fontName='Helvetica-Oblique', fontSize=9.2, leading=13, textColor=INK_MUTED))
    ss.add(ParagraphStyle('TinyMono', parent=ss['Normal'], fontName='Courier', fontSize=8, leading=11, textColor=INK_MUTED))
    ss.add(ParagraphStyle('BadgeText', parent=ss['Normal'], fontName='Helvetica-Bold', fontSize=8, leading=10, textColor=WHITE, alignment=TA_CENTER))
    ss.add(ParagraphStyle('TableCell', parent=ss['Normal'], fontName='Helvetica', fontSize=9, leading=12.5, textColor=INK))
    ss.add(ParagraphStyle('TableCellCenter', parent=ss['Normal'], fontName='Helvetica', fontSize=9, leading=12.5, textColor=INK, alignment=TA_CENTER))
    ss.add(ParagraphStyle('RiskCount', parent=ss['Normal'], fontName='Helvetica-Bold', fontSize=18, leading=22, textColor=INK, alignment=TA_CENTER))
    ss.add(ParagraphStyle('TableHeaderWhite', parent=ss['Normal'], fontName='Helvetica-Bold', fontSize=8.5, leading=11, textColor=WHITE, letterSpacing=0.3))
    ss.add(ParagraphStyle('Caption', parent=ss['Normal'], fontName='Helvetica-Oblique', fontSize=8.3, leading=11, textColor=INK_MUTED, alignment=TA_CENTER, spaceBefore=3, spaceAfter=10))
    return ss

def _spaced_text(c, x, y, text, font, size, color, spacing=1.0, alpha=1.0):
    c.saveState()
    c.setFillColor(color)
    c.setFillAlpha(alpha)
    t = c.beginText(x, y)
    t.setFont(font, size)
    t.setCharSpace(spacing)
    t.textOut(text)
    c.drawText(t)
    c.restoreState()

def draw_cover(c: canvas.Canvas, doc):
    meta = REPORT_META
    c.saveState()
    c.setFillColor(WHITE)
    c.rect(0, 0, PAGE_W, PAGE_H, fill=1, stroke=0)
    c.setFillColor(RED)
    c.rect(0, PAGE_H - 7 * mm, PAGE_W, 7 * mm, fill=1, stroke=0)
    logo_data = load_logo_transparent(LOGO_PATH) if os.path.exists(LOGO_PATH) else None
    if logo_data:
        try:
            reader, iw, ih = logo_data
            logo_w = 29 * mm
            logo_h = logo_w * ih / iw
            logo_x = PAGE_W - MARGIN - logo_w
            logo_y = PAGE_H - 18 * mm - logo_h
            c.drawImage(reader, logo_x, logo_y, width=logo_w, height=logo_h,
                        preserveAspectRatio=True, mask='auto')
        except Exception:
            pass
    _spaced_text(
        c, MARGIN, PAGE_H - 105 * mm,
        'VULNERABILITY ASSESSMENT & PENETRATION TESTING',
        'Helvetica-Bold', 10, RED, spacing=1.0
    )
    title = meta.get('project') or 'Laporan Pengujian Keamanan'
    title_lines = textwrap.wrap(title, width=25)[:3]
    title_y = PAGE_H - 128 * mm
    c.setFillColor(INK)
    c.setFont('Helvetica-Bold', 29)
    for line in title_lines:
        c.drawString(MARGIN, title_y, line)
        title_y -= 34
    client_y = title_y - 2
    c.setStrokeColor(RED)
    c.setLineWidth(2.5)
    c.line(MARGIN, client_y + 4, MARGIN + 15 * mm, client_y + 4)
    c.setFillColor(INK_MUTED)
    c.setFont('Helvetica', 14)
    c.drawString(MARGIN + 21 * mm, client_y, meta.get('client') or 'ADR GROUP')
    panel_h = 65 * mm
    c.setFillColor(colors.HexColor('#FCEBEC'))
    c.rect(0, 0, PAGE_W, panel_h, fill=1, stroke=0)
    c.setStrokeColor(RED)
    c.setLineWidth(0.8)
    c.line(0, panel_h, PAGE_W, panel_h)
    classification = meta.get('classification', 'Confidential').upper()
    badge_font = 8.5
    badge_w = c.stringWidth(classification, 'Helvetica-Bold', badge_font) + 22
    badge_h = 17
    badge_x = (PAGE_W - badge_w) / 2
    badge_y = panel_h - badge_h / 2
    c.setFillColor(WHITE)
    c.setStrokeColor(RED)
    c.setLineWidth(0.9)
    c.roundRect(badge_x, badge_y, badge_w, badge_h, 8.5, fill=1, stroke=1)
    c.setFillColor(RED)
    c.setFont('Helvetica-Bold', badge_font)
    c.drawCentredString(PAGE_W / 2, badge_y + 5.2, classification)
    cols = [
        ('TANGGAL LAPORAN', fmt_date(meta.get('report_date'))),
        ('VERSI DOKUMEN', meta.get('version') or '1.0'),
        ('PERIODE PENGUJIAN',
         f"{fmt_date(meta.get('test_start'))} - {fmt_date(meta.get('test_end'))}"),
        ('DISUSUN OLEH', meta.get('prepared_by') or '—'),
    ]
    grid_left = MARGIN
    grid_right = PAGE_W - MARGIN
    grid_w = grid_right - grid_left
    col_w = grid_w / 2
    top_y = panel_h - 19 * mm
    mid_y = 30 * mm
    c.setStrokeColor(colors.HexColor('#E7AEB1'))
    c.setLineWidth(0.55)
    c.line(grid_left + col_w, 15 * mm, grid_left + col_w, panel_h - 13 * mm)
    c.line(grid_left, mid_y, grid_right, mid_y)
    label_positions = [top_y, top_y, 23 * mm, 23 * mm]
    value_positions = [top_y - 5 * mm, top_y - 5 * mm, 18 * mm, 18 * mm]
    for i, (label, value) in enumerate(cols):
        col, row = i % 2, i // 2
        x = grid_left + col * col_w
        if col == 1:
            x += 8 * mm
        y_label = label_positions[i]
        y_value = value_positions[i]
        c.setFillColor(RED)
        c.setFont('Helvetica-Bold', 7.5)
        c.drawString(x, y_label, label)
        value = str(value)
        font_size = 11.5
        max_w = col_w - 10 * mm
        while c.stringWidth(value, 'Helvetica-Bold', font_size) > max_w and font_size > 8:
            font_size -= 0.5
        c.setFillColor(INK)
        c.setFont('Helvetica-Bold', font_size)
        c.drawString(x, y_value, value)
    c.setFillColor(INK_MUTED)
    c.setFont('Helvetica', 7)
    c.drawCentredString(
        PAGE_W / 2, 4.5 * mm,
        'Dokumen ini bersifat rahasia dan hanya untuk pihak yang berwenang.'
    )
    c.restoreState()

def draw_header_footer(c: canvas.Canvas, doc):
    meta = REPORT_META
    c.saveState()
    c.setStrokeColor(LINE); c.setLineWidth(0.6)
    c.line(MARGIN, PAGE_H - 14 * mm, PAGE_W - MARGIN, PAGE_H - 14 * mm)
    c.setFont('Helvetica', 7.6); c.setFillColor(INK_MUTED)
    running = f"{meta.get('client', '')} — {meta.get('project', '')}"
    c.drawString(MARGIN, PAGE_H - 12 * mm, running[:90])
    c.drawRightString(PAGE_W - MARGIN, PAGE_H - 12 * mm, (meta.get('classification', 'Confidential')).upper())
    c.restoreState()

class NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        canvas.Canvas.__init__(self, *args, **kwargs)
        self._saved_page_states = []
    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()
    def save(self):
        total_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_number(total_pages)
            canvas.Canvas.showPage(self)
        canvas.Canvas.save(self)
    def draw_page_number(self, total_pages):
        if self._pageNumber == 1: return
        self.saveState()
        self.setStrokeColor(LINE); self.setLineWidth(0.6)
        self.line(MARGIN, 16 * mm, PAGE_W - MARGIN, 16 * mm)
        self.setFont('Helvetica', 7.8); self.setFillColor(INK_MUTED)
        self.drawString(MARGIN, 11 * mm, REPORT_META.get('doc_ref', 'VAPT Report'))
        self.drawRightString(PAGE_W - MARGIN, 11 * mm, f"Page {self._pageNumber - 1} of {total_pages - 1}")
        self.restoreState()

def build_doc(output_path):
    doc = BaseDocTemplate(output_path, pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN, topMargin=24 * mm, bottomMargin=22 * mm)
    cover_frame = Frame(0, 0, PAGE_W, PAGE_H, id='cover', showBoundary=0, leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    normal_frame = Frame(MARGIN, 22 * mm, CONTENT_W, PAGE_H - 46 * mm, id='normal', showBoundary=0)
    doc.addPageTemplates([
        PageTemplate(id='Cover', frames=[cover_frame], onPage=draw_cover),
        PageTemplate(id='Normal', frames=[normal_frame], onPage=draw_header_footer),
    ])
    return doc

def build_doc_control_table(meta, styles):
    rows = [
        ['Proyek', meta.get('project') or '—'],
        ['Periode Pengujian', f"{fmt_date(meta.get('test_start'))} – {fmt_date(meta.get('test_end'))}"],
        ['Disusun Oleh', meta.get('prepared_by') or '—'],
        ['Versi Dokumen', meta.get('version') or '1.0'],
        ['Metodologi', ', '.join(meta.get('methodology') or []) or '—'],
    ]
    data = [[Paragraph(f"<b>{esc(k)}</b>", styles['TableCell']), Paragraph(esc(v), styles['TableCell'])] for k, v in rows]
    t = Table(data, colWidths=[42 * mm, CONTENT_W - 42 * mm])
    t.setStyle(TableStyle([
        ('GRID', (0, 0), (-1, -1), 0.5, LINE), ('BACKGROUND', (0, 0), (0, -1), TAG_BG),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6), ('LEFTPADDING', (0, 0), (-1, -1), 8),
    ]))
    return t

def build_risk_summary(findings, styles):
    counts = {k: 0 for k in SEVERITY_ORDER}
    for f in findings: counts[f.get('severity', 'info')] += 1
    total = sum(counts.values()) or 1
    cell_w = CONTENT_W / 5
    header_cells, num_cells = [], []
    for key in SEVERITY_ORDER:
        meta = SEVERITY[key]
        header_cells.append(Paragraph(f"<b>{meta['label']}</b>", styles['BadgeText']))
        hexcolor = '#' + meta['color'].hexval()[2:]
        num_cells.append(Paragraph(f'<font color="{hexcolor}">{counts[key]}</font>', styles['RiskCount']))
    t = Table([header_cells, num_cells], colWidths=[cell_w] * 5)
    style_cmds = [
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'), ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('TOPPADDING', (0, 0), (-1, 0), 5), ('BOTTOMPADDING', (0, 0), (-1, 0), 5),
        ('TOPPADDING', (0, 1), (-1, 1), 8), ('BOTTOMPADDING', (0, 1), (-1, 1), 10),
        ('BOX', (0, 0), (-1, -1), 0.5, LINE), ('INNERGRID', (0, 0), (-1, -1), 0.5, LINE),
    ]
    for i, key in enumerate(SEVERITY_ORDER):
        style_cmds.append(('BACKGROUND', (i, 0), (i, 0), SEVERITY[key]['color']))
        style_cmds.append(('TEXTCOLOR', (i, 1), (i, 1), SEVERITY[key]['color']))
    t.setStyle(TableStyle(style_cmds))
    bar_cells, bar_widths = [], []
    for key in SEVERITY_ORDER:
        if counts[key] > 0:
            bar_cells.append('')
            bar_widths.append(max(CONTENT_W * counts[key] / total, 2))
    elements = [t, Spacer(1, 8)]
    if bar_cells:
        bar = Table([bar_cells], colWidths=bar_widths, rowHeights=[5])
        bar_style = [('LEFTPADDING', (0, 0), (-1, -1), 0), ('RIGHTPADDING', (0, 0), (-1, -1), 0), ('TOPPADDING', (0, 0), (-1, -1), 0), ('BOTTOMPADDING', (0, 0), (-1, -1), 0)]
        idx = 0
        for key in SEVERITY_ORDER:
            if counts[key] > 0:
                bar_style.append(('BACKGROUND', (idx, 0), (idx, 0), SEVERITY[key]['color']))
                idx += 1
        bar.setStyle(TableStyle(bar_style))
        elements += [bar, Spacer(1, 4)]
    return elements

def build_findings_overview_table(findings, styles):
    header = [Paragraph('ID', styles['TableHeaderWhite']), Paragraph('JUDUL TEMUAN', styles['TableHeaderWhite']), Paragraph('SEVERITY', styles['TableHeaderWhite']), Paragraph('CVSS', styles['TableHeaderWhite']), Paragraph('STATUS', styles['TableHeaderWhite'])]
    data = [header]
    for i, f in enumerate(findings):
        data.append([
            Paragraph(f"F-{i+1:02d}", styles['TableCell']),
            Paragraph(esc(f.get('title') or 'Tanpa judul'), styles['TableCell']),
            severity_badge(f.get('severity', 'info'), styles),
            Paragraph(esc(f.get('cvss') or '—'), styles['TableCellCenter']),
            Paragraph(esc(f.get('status') or 'Open'), styles['TableCell']),
        ])
    col_widths = [16 * mm, CONTENT_W - 16 * mm - 30 * mm - 20 * mm - 26 * mm, 30 * mm, 20 * mm, 26 * mm]
    t = Table(data, colWidths=col_widths, repeatRows=1)
    t.setStyle(TableStyle([
        ('GRID', (0, 0), (-1, -1), 0.4, LINE_SOFT), ('BACKGROUND', (0, 0), (-1, 0), NAVY),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'), ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6), ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#FCFBF8')]),
    ]))
    return t

def build_finding_detail(idx, f, styles):
    sev = f.get('severity', 'info')
    sev_color = SEVERITY[sev]['color']
    head_table = Table([[
        Paragraph(f"<font size=8 color='#5B6470'>F-{idx+1:02d}</font><br/><b>{esc(f.get('title') or 'Tanpa judul')}</b>", styles['FindingHeading']),
        severity_badge(sev, styles),
    ]], colWidths=[CONTENT_W - 30 * mm, 30 * mm])
    head_table.setStyle(TableStyle([
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'), ('ALIGN', (1, 0), (1, 0), 'RIGHT'),
        ('LEFTPADDING', (0, 0), (-1, -1), 0), ('RIGHTPADDING', (0, 0), (-1, -1), 0),
        ('TOPPADDING', (0, 0), (-1, -1), 0), ('BOTTOMPADDING', (0, 0), (-1, -1), 0),
    ]))
    meta_bits = []
    if f.get('cvss'): meta_bits.append(f"CVSS {esc(f['cvss'])}")
    if f.get('cwe'): meta_bits.append(esc(f['cwe']))
    meta_bits.append(f"Status: {esc(f.get('status') or 'Open')}")
    meta_line = Paragraph('   •   '.join(meta_bits), styles['TinyMono'])
    elements = [head_table, Spacer(1, 4), meta_line, Spacer(1, 6), HRFlowable(width='100%', thickness=2.2, color=sev_color, spaceAfter=8)]
    # --- RENDER SECTION DENGAN ALIGNMENT TIGA KOLOM ---
    # Kolom 1: indentasi huruf section (A., B., C.)
    # Kolom 2: marker bullet/numbering
    # Kolom 3: isi. Wrapping otomatis tetap berada di kolom isi.
    LETTER_WIDTH = 5 * mm
    MARKER_WIDTH = 3.5 * mm
    CONTENT_WIDTH = CONTENT_W - LETTER_WIDTH - MARKER_WIDTH
    marker_style = ParagraphStyle(
        'FindingListMarker',
        parent=styles['Body'],
        fontSize=9.7,
        leading=14.5,
        alignment=TA_LEFT,
    )
    def parse_list_items(raw_content):
        """Parse list; baris berindentasi tanpa marker menjadi lanjutan item."""
        parsed = []
        for raw_line in (raw_content or '').splitlines():
            if not raw_line.strip():
                continue
            is_continuation = raw_line[0].isspace()
            line = raw_line.strip()
            # Kenali prefix manual seperti A., B), 1., 2), bullet, atau dash.
            marker_match = re.match(
                r'^(?:[A-Z][.)]\s+|\d+[.)]\s+|[•*\-]\s*)',
                line
            )
            if parsed and is_continuation and not marker_match:
                parsed[-1] += '<br/>' + esc(line)
                continue
            if marker_match:
                line = line[marker_match.end():]
            if line:
                parsed.append(esc(line))
        return parsed
    def render_section(letter, title, content, is_list=False, list_type='bullet'):
        if not content:
            return
        # Heading memakai dua kolom: huruf section dan judul.
        heading_table = Table(
            [[
                Paragraph(f"<b>{letter}.</b>", styles['Body']),
                Paragraph(f"<b>{title.upper()}</b>", styles['Body']),
            ]],
            colWidths=[LETTER_WIDTH, CONTENT_W - LETTER_WIDTH],
            hAlign='LEFT',
        )
        heading_table.setStyle(TableStyle([
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('LEFTPADDING', (0, 0), (-1, -1), 0),
            ('RIGHTPADDING', (0, 0), (-1, -1), 0),
            ('TOPPADDING', (0, 0), (-1, -1), 0),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 2),
        ]))
        elements.append(heading_table)
        if is_list:
            items = parse_list_items(content)
            rows = []
            for index, item in enumerate(items, start=1):
                if list_type == 'number':
                    marker = f'{index}.'
                elif list_type == 'alpha':
                    marker = f'{chr(64 + index)}.'
                else:
                    marker = '•'
                rows.append([
                    '',
                    Paragraph(marker, marker_style),
                    Paragraph(item, styles['Body']),
                ])
            if rows:
                content_table = Table(
                    rows,
                    colWidths=[LETTER_WIDTH, MARKER_WIDTH, CONTENT_WIDTH],
                    hAlign='LEFT',
                )
                content_table.setStyle(TableStyle([
                    ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                    ('LEFTPADDING', (0, 0), (-1, -1), 0),
                    ('RIGHTPADDING', (0, 0), (-1, -1), 0),
                    ('TOPPADDING', (0, 0), (-1, -1), 0),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
                ]))
                elements.append(content_table)
        else:
            paragraph = Paragraph(esc(content).replace('\n', '<br/>'), styles['Body'])
            content_table = Table(
                [['', paragraph]],
                colWidths=[LETTER_WIDTH, CONTENT_W - LETTER_WIDTH],
                hAlign='LEFT',
            )
            content_table.setStyle(TableStyle([
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                ('LEFTPADDING', (0, 0), (-1, -1), 0),
                ('RIGHTPADDING', (0, 0), (-1, -1), 0),
                ('TOPPADDING', (0, 0), (-1, -1), 0),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 0),
            ]))
            elements.append(content_table)
        elements.append(Spacer(1, 7))
    # --- RENDER DATA ---
    render_section('A', 'Deskripsi', f.get('description'), is_list=False)
    render_section('B', 'Dampak', f.get('impact'), is_list=True, list_type='bullet')
    render_section('C', 'Langkah Reproduksi', f.get('steps'), is_list=True, list_type='number')
    if f.get('asset'):
        render_section('D', 'Aset / URL Terdampak', f.get('asset'), is_list=True, list_type='bullet')
        next_letter = 'E'
    else:
        next_letter = 'D'
    render_section(next_letter, 'Rekomendasi', f.get('recommendation'), is_list=False)
    next_letter = chr(ord(next_letter) + 1)
    render_section(next_letter, 'Referensi', f.get('references'), is_list=False)
    # POC Images
    poc_images = f.get('poc_images') or []
    if poc_images:
        next_letter = chr(ord(next_letter) + 1)
        render_section(next_letter, 'Proof Of Concept', '', is_list=False)
        max_w = CONTENT_W - (5 * mm) - 10
        for i, img_path in enumerate(poc_images):
            if not os.path.exists(img_path): continue
            img = scaled_image(img_path, max_w, 260)
            if img:
                img.hAlign = 'LEFT'
                img_table = Table([['', img]], colWidths=[5 * mm, CONTENT_W - (5 * mm)])
                img_table.setStyle(TableStyle([
                    ('LEFTPADDING', (0,0), (-1,-1), 0),
                    ('RIGHTPADDING', (0,0), (-1,-1), 0),
                    ('TOPPADDING', (0,0), (-1,-1), 0),
                    ('BOTTOMPADDING', (0,0), (-1,-1), 0),
                    ('VALIGN', (0,0), (-1,-1), 'TOP'),
                ]))
                elements.append(img_table)
                elements.append(Paragraph(f"Gambar {idx+1}.{i+1} — Bukti eksploitasi / hasil pengujian", styles['Caption']))
    return KeepTogether(elements) if len(poc_images) == 0 else elements

def generate_pdf(data, output_path):
    global REPORT_META
    meta = data['meta']
    REPORT_META = dict(meta)
    REPORT_META['doc_ref'] = f"{meta.get('client', 'VAPT')}-{meta.get('version', '1.0')}".replace(' ', '_')
    styles = build_styles()
    doc = build_doc(output_path)
    story = [NextPageTemplate('Normal'), PageBreak()]
    story.append(Paragraph('Kontrol Dokumen', styles['SectionHeading']))
    story.append(build_doc_control_table(meta, styles))
    story.append(Spacer(1, 16))
    story.append(Paragraph('Ringkasan Eksekutif', styles['SectionHeading']))
    story.append(Paragraph(esc(data.get('exec_summary')) or '<i>Belum diisi.</i>', styles['Body']))
    story.append(Spacer(1, 16))
    story.append(Paragraph('Ruang Lingkup', styles['SectionHeading']))
    scope = data.get('scope', {})
    in_scope = lines_to_bullets(scope.get('in_scope'))
    out_scope = lines_to_bullets(scope.get('out_scope'))
    def append_scope_list(items):
        # Marker dan teks dibuat dalam dua kolom agar jaraknya konsisten.
        if not items:
            return
        rows = [
            [
                Paragraph('•', styles['Body']),
                Paragraph(esc(item), styles['Body']),
            ]
            for item in items
        ]
        scope_table = Table(
            rows,
            colWidths=[4 * mm, CONTENT_W - (4 * mm)],
            hAlign='LEFT',
        )
        scope_table.setStyle(TableStyle([
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('LEFTPADDING', (0, 0), (-1, -1), 0),
            ('RIGHTPADDING', (0, 0), (-1, -1), 0),
            ('TOPPADDING', (0, 0), (-1, -1), 0),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 0),
        ]))
        story.append(scope_table)

    if in_scope:
        story.append(Paragraph('IN-SCOPE', styles['SubLabel']))
        append_scope_list(in_scope)
    if out_scope:
        story.append(Paragraph('OUT-OF-SCOPE', styles['SubLabel']))
        append_scope_list(out_scope)
    story.append(Spacer(1, 16))
    findings = data.get('findings', [])
    findings_sorted = sorted(findings, key=lambda f: SEVERITY_ORDER.index(f.get('severity', 'info')))
    story.append(Paragraph('Ringkasan Risiko', styles['SectionHeading']))
    story += build_risk_summary(findings, styles)
    story.append(Spacer(1, 10))
    story.append(Paragraph('Tabel Ringkasan Temuan', styles['SubLabel']))
    story.append(Spacer(1, 4))
    story.append(build_findings_overview_table(findings_sorted, styles))
    story.append(Spacer(1, 12))
    story.append(PageBreak())
    story.append(Paragraph('Detail Temuan', styles['SectionHeading']))
    if not findings_sorted:
        story.append(Paragraph('<i>Belum ada temuan ditambahkan.</i>', styles['Body']))
    for i, f in enumerate(findings_sorted):
        detail = build_finding_detail(i, f, styles)
        if isinstance(detail, list): story += detail
        else: story.append(detail)
        story.append(Spacer(1, 14))
    story.append(PageBreak())
    story.append(Paragraph('Kesimpulan & Rekomendasi Umum', styles['SectionHeading']))
    story.append(Paragraph(esc(data.get('conclusion')) or '<i>Belum diisi.</i>', styles['Body']))
    story.append(Spacer(1, 16))
    story.append(Paragraph('Lampiran', styles['SectionHeading']))
    story.append(Paragraph('TOOLS YANG DIGUNAKAN', styles['SubLabel']))
    tools = [t.strip() for t in (data.get('tools_used') or '').split(',') if t.strip()]
    story.append(Paragraph(', '.join(esc(t) for t in tools) if tools else '<i>—</i>', styles['Body']))
    story.append(Paragraph('DISCLAIMER', styles['SubLabel']))
    story.append(Paragraph(esc(data.get('disclaimer')), styles['BodyMuted']))
    doc.build(story, canvasmaker=NumberedCanvas)
    return output_path
