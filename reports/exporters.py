"""Render a Report as PDF (reportlab), Excel (xlsxwriter) or CSV (one table → .csv, several → .zip of CSVs).

Device names, hostnames and notification text come from the network and are untrusted: PDF text is XML-escaped,
spreadsheet strings are written as strings (never formulas), and CSV cells that a spreadsheet would execute are
prefixed with an apostrophe (CSV/formula injection).
"""
from __future__ import annotations

import csv
import io
import os
import re
import time
import zipfile
from typing import Any
from xml.sax.saxutils import escape

from reports.report_builder import Chart, Report, Table, column_header, flat_rows, fmt_ts, fmt_value

SERIES = ["#257de0", "#f47230"]          # categorical slots 1-2 of the validated reference palette, fixed order
INK, INK2, GRID, HEAD = "#191919", "#666666", "#dddddd", "#eef3f9"
PDF_MAX_ROWS = 400                      # longer tables are complete in Excel/CSV
FONT_DIR = "/usr/share/fonts/truetype/dejavu"


def filename(report: Report, ext: str) -> str:
    a = time.strftime("%Y%m%d", time.localtime(report.start))
    b = time.strftime("%Y%m%d", time.localtime(report.end - 1))
    return f"nexus-laporan-{a}-{b}.{ext}"


def period_text(report: Report) -> str:
    return f"{fmt_ts(report.start)} – {fmt_ts(report.end)}"


# ------------------------------------------------------------------ CSV
_DANGER = ("=", "+", "-", "@", "\t", "\r")


def _safe_cell(v: Any) -> Any:
    if isinstance(v, str) and v.startswith(_DANGER):
        return "'" + v
    return "" if v is None else v


def _csv_bytes(table: Table) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([column_header(c) for c in table.columns])
    for row in flat_rows(table):
        w.writerow([_safe_cell(v) for v in row])
    return ("﻿" + buf.getvalue()).encode("utf-8")      # BOM: Excel opens UTF-8 correctly


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:40] or "tabel"


def to_csv(report: Report) -> tuple[bytes, str, str]:
    """(content, filename, media type)."""
    tables = [(s, t) for s in report.sections for t in s.tables]
    summary = [(s, k, v) for s in report.sections for k, v in s.summary]
    if len(tables) == 1 and not summary:
        return _csv_bytes(tables[0][1]), filename(report, "csv"), "text/csv; charset=utf-8"
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        if summary:
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["Bagian", "Ukuran", "Nilai"])
            w.writerows([[_safe_cell(s.title), _safe_cell(k), _safe_cell(v)] for s, k, v in summary])
            z.writestr("00-ringkasan.csv", "﻿" + buf.getvalue())
        for i, (s, t) in enumerate(tables, 1):
            z.writestr(f"{i:02d}-{_slug(s.key)}-{_slug(t.title)}.csv", _csv_bytes(t))
    return out.getvalue(), filename(report, "zip"), "application/zip"


# ------------------------------------------------------------------ Excel
def to_xlsx(report: Report) -> tuple[bytes, str, str]:
    import xlsxwriter

    out = io.BytesIO()
    wb = xlsxwriter.Workbook(out, {"in_memory": True, "strings_to_formulas": False, "strings_to_urls": False,
                                   "strings_to_numbers": False, "default_date_format": "dd/mm/yyyy hh:mm"})
    title = wb.add_format({"bold": True, "font_size": 14})
    bold = wb.add_format({"bold": True})
    muted = wb.add_format({"font_color": INK2, "italic": True})
    head = wb.add_format({"bold": True, "bg_color": HEAD, "border": 1, "border_color": GRID, "text_wrap": True,
                          "valign": "top"})
    num = {"int": wb.add_format({"num_format": "#,##0"}), "float": wb.add_format({"num_format": "0.0"}),
           "pct": wb.add_format({"num_format": "0.0"}), "duration": wb.add_format({"num_format": "0.00"}),
           "ms": wb.add_format({"num_format": "0"}), "bytes": wb.add_format({"num_format": "#,##0"})}
    used: set[str] = set()

    def sheet_name(text: str) -> str:
        base = re.sub(r"[\[\]:*?/\\']", " ", text).strip()[:31] or "Tabel"
        name, i = base, 2
        while name.lower() in used:
            name, i = f"{base[:27]} {i}", i + 1
        used.add(name.lower())
        return name

    ws = wb.add_worksheet(sheet_name("Ringkasan"))
    ws.set_column(0, 0, 34)
    ws.set_column(1, 1, 70)
    ws.write_string(0, 0, report.title, title)
    ws.write_string(1, 0, "Periode")
    ws.write_string(1, 1, period_text(report))
    ws.write_string(2, 0, "Dibuat")
    ws.write_string(2, 1, f"{fmt_ts(report.generated_at)} oleh {report.generated_by or '—'}")
    r = 4
    for s in report.sections:
        ws.write_string(r, 0, s.title, bold)
        r += 1
        for k, v in s.summary:
            ws.write_string(r, 0, k)
            ws.write_string(r, 1, v)
            r += 1
        for n in s.notes:
            ws.write_string(r, 0, n, muted)
            r += 1
        r += 1

    chart_rows: list[tuple[Chart, str, int]] = []
    for s in report.sections:
        for t in s.tables:
            sh = wb.add_worksheet(sheet_name(t.title))
            sh.write_string(0, 0, f"{s.title}: {t.title}", bold)
            row = 1
            if t.note:
                sh.write_string(row, 0, t.note, muted)
                row += 1
            if t.truncated:
                sh.write_string(row, 0, f"Dipotong: hanya {len(t.rows)} baris pertama.", muted)
                row += 1
            row += 1
            for ci, c in enumerate(t.columns):
                sh.write_string(row, ci, column_header(c), head)
                sh.set_column(ci, ci, 22 if c.kind in ("text", "ts") else 14)
            first = row
            for vals in flat_rows(t):
                row += 1
                for ci, (c, v) in enumerate(zip(t.columns, vals)):
                    if v is None:
                        continue
                    if isinstance(v, (int, float)) and not isinstance(v, bool):
                        sh.write_number(row, ci, v, num.get(c.kind))
                    else:
                        sh.write_string(row, ci, str(v))
            if t.rows:
                sh.autofilter(first, 0, row, len(t.columns) - 1)
            else:
                sh.write_string(row + 1, 0, "Tidak ada data dalam periode ini.", muted)
            sh.freeze_panes(first + 1, 0)
        for ch in s.charts:
            chart_rows.append((ch, s.title, 0))

    if chart_rows:
        data = wb.add_worksheet(sheet_name("Data grafik"))
        gs = wb.add_worksheet(sheet_name("Grafik"))
        drow, grow = 0, 0
        for ch, sec, _ in chart_rows:
            data.write_string(drow, 0, f"{sec}: {ch.title}", bold)
            data.write_string(drow + 1, 0, "Label", head)
            for si, (name, _) in enumerate(ch.series):
                data.write_string(drow + 1, si + 1, name, head)
            for li, label in enumerate(ch.labels):
                data.write_string(drow + 2 + li, 0, label)
                for si, (_, vals) in enumerate(ch.series):
                    if vals[li] is not None:
                        data.write_number(drow + 2 + li, si + 1, vals[li])
            n = len(ch.labels)
            xc = wb.add_chart({"type": "column" if ch.kind == "bar" else "line"})
            for si, (name, _) in enumerate(ch.series):
                spec = {"name": name, "categories": [data.name, drow + 2, 0, drow + 1 + n, 0],
                        "values": [data.name, drow + 2, si + 1, drow + 1 + n, si + 1]}
                if ch.kind == "bar":
                    spec.update(fill={"color": SERIES[si % 2]}, border={"none": True}, gap=60)
                else:
                    spec.update(line={"color": SERIES[si % 2], "width": 2},
                                marker={"type": "circle", "size": 6, "fill": {"color": SERIES[si % 2]},
                                        "border": {"color": "#ffffff"}})
                xc.add_series(spec)
            xc.set_title({"name": f"{sec}: {ch.title}", "name_font": {"size": 11, "bold": True, "color": INK}})
            xc.set_legend({"position": "bottom"} if len(ch.series) > 1 else {"none": True})
            xc.set_y_axis({"major_gridlines": {"visible": True, "line": {"color": GRID}}, "line": {"none": True},
                           "num_font": {"color": INK2}})
            xc.set_x_axis({"num_font": {"color": INK2, "rotation": -45 if n > 8 else 0}})
            xc.set_size({"width": 760, "height": 340})
            gs.insert_chart(grow, 0, xc)
            grow += 18
            drow += n + 4
    wb.close()
    return out.getvalue(), filename(report, "xlsx"), \
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


# ------------------------------------------------------------------ PDF
def _fonts() -> tuple[str, str]:
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    reg, bold = os.path.join(FONT_DIR, "DejaVuSans.ttf"), os.path.join(FONT_DIR, "DejaVuSans-Bold.ttf")
    if os.path.exists(reg) and os.path.exists(bold):
        if "NexusSans" not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont("NexusSans", reg))
            pdfmetrics.registerFont(TTFont("NexusSans-Bold", bold))
        return "NexusSans", "NexusSans-Bold"
    return "Helvetica", "Helvetica-Bold"      # Latin-1 only; DejaVu is present on Ubuntu


def _pdf_chart(ch: Chart, width: float, font: str):
    from reportlab.graphics.charts.barcharts import VerticalBarChart
    from reportlab.graphics.charts.legends import Legend
    from reportlab.graphics.charts.linecharts import HorizontalLineChart
    from reportlab.graphics.shapes import Drawing, String
    from reportlab.graphics.widgets.markers import makeMarker
    from reportlab.lib import colors

    height = 190
    d = Drawing(width, height)
    c = VerticalBarChart() if ch.kind == "bar" else HorizontalLineChart()
    c.x, c.y, c.width, c.height = 40, 50, width - 60, height - 80
    c.data = [[v if v is not None else 0 for v in vals] for _, vals in ch.series] if ch.kind == "bar" else \
        [[v for v in vals] for _, vals in ch.series]
    c.categoryAxis.categoryNames = ch.labels
    lab = c.categoryAxis.labels
    lab.fontName, lab.fontSize, lab.fillColor = font, 6.5, colors.HexColor(INK2)
    if ch.kind == "bar":
        c.barLabels.fontName = font
    if len(ch.labels) > 8:
        lab.angle, lab.boxAnchor, lab.dy = 35, "ne", -2
    c.categoryAxis.strokeColor = colors.HexColor(GRID)
    va = c.valueAxis
    va.labels.fontName, va.labels.fontSize, va.labels.fillColor = font, 7, colors.HexColor(INK2)
    va.strokeColor = colors.white
    va.visibleGrid, va.gridStrokeColor, va.gridStrokeWidth = 1, colors.HexColor(GRID), 0.5
    vals = [v for _, s in ch.series for v in s if v is not None]
    if vals and min(vals) >= 0:
        va.valueMin = 0
    elif vals:                                  # e.g. dBm: all negative; keep the category axis at the bottom
        va.valueMin, va.valueMax = 10 * ((min(vals) - 5) // 10), 10 * -((-max(vals) - 5) // 10)
        c.categoryAxis.joinAxisMode = "bottom"
    if ch.unit == "%":
        va.valueMax = 100
    for i in range(len(ch.series)):
        col = colors.HexColor(SERIES[i % 2])
        if ch.kind == "bar":
            c.bars[i].fillColor, c.bars[i].strokeColor, c.bars[i].strokeWidth = col, colors.white, 1
        else:
            c.lines[i].strokeColor, c.lines[i].strokeWidth = col, 2
            c.lines[i].symbol = makeMarker("Circle", fillColor=col, strokeColor=colors.white, strokeWidth=1, size=6)
    if ch.kind == "bar":
        c.barSpacing, c.groupSpacing = 1, 6
    d.add(c)
    d.add(String(0, height - 12, ch.title, fontName=font, fontSize=9, fillColor=colors.HexColor(INK)))
    if len(ch.series) > 1:
        lg = Legend()
        lg.x, lg.y, lg.alignment, lg.columnMaximum = width - 170, height - 6, "right", 1
        lg.fontName, lg.fontSize, lg.dx, lg.dy, lg.deltax = font, 7.5, 8, 8, 70
        lg.colorNamePairs = [(colors.HexColor(SERIES[i % 2]), n) for i, (n, _) in enumerate(ch.series)]
        d.add(lg)
    return d


def to_pdf(report: Report) -> tuple[bytes, str, str]:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (KeepTogether, LongTable, PageBreak, Paragraph, SimpleDocTemplate, Spacer,
                                    TableStyle)
    from reportlab.platypus import Table as PTable

    font, fbold = _fonts()
    st = {
        "title": ParagraphStyle("t", fontName=fbold, fontSize=17, leading=21, textColor=colors.HexColor(INK)),
        "h1": ParagraphStyle("h1", fontName=fbold, fontSize=13, leading=17, spaceBefore=4, spaceAfter=6),
        "h2": ParagraphStyle("h2", fontName=fbold, fontSize=10, leading=13, spaceBefore=8, spaceAfter=4),
        "body": ParagraphStyle("b", fontName=font, fontSize=8.5, leading=11),
        "muted": ParagraphStyle("m", fontName=font, fontSize=7.5, leading=10, textColor=colors.HexColor(INK2)),
        "cell": ParagraphStyle("c", fontName=font, fontSize=6.8, leading=8.4),
        "head": ParagraphStyle("hd", fontName=fbold, fontSize=6.8, leading=8.4),
    }
    page_w, page_h = landscape(A4)
    margin = 12 * mm
    avail = page_w - 2 * margin
    out = io.BytesIO()

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont(font, 7)
        canvas.setFillColor(colors.HexColor(INK2))
        canvas.drawString(margin, 7 * mm, f"NEXUS — {period_text(report)}")
        canvas.drawRightString(page_w - margin, 7 * mm, f"Halaman {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(out, pagesize=(page_w, page_h), leftMargin=margin, rightMargin=margin, topMargin=margin,
                            bottomMargin=14 * mm, title=report.title, author="NEXUS", subject=period_text(report))
    P = lambda text, style="body": Paragraph(escape(str(text)), st[style])  # noqa: E731
    story: list[Any] = [P(report.title, "title"), Spacer(1, 3 * mm),
                        P(f"Periode: {period_text(report)}"),
                        P(f"Dibuat: {fmt_ts(report.generated_at)} oleh {report.generated_by or '—'}"),
                        P("Semua angka dihitung dari riwayat yang tersimpan di database NEXUS (data nyata, bukan estimasi).",
                          "muted"), Spacer(1, 5 * mm)]

    def kv_table(items: list[tuple[str, str]]):
        t = PTable([[P(k), P(v)] for k, v in items], colWidths=[70 * mm, avail - 70 * mm])
        t.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.4, colors.HexColor(GRID)),
                               ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 2),
                               ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
        return t

    def data_table(t: Table):
        rows = t.rows[:PDF_MAX_ROWS]
        weights = [c.width or (2.0 if c.kind == "text" else 1.4 if c.kind in ("ts", "duration") else 1.0)
                   for c in t.columns]
        span = avail * (0.55 if len(t.columns) <= 3 else 1.0)
        widths = [span * w / sum(weights) for w in weights]
        body = [[Paragraph(escape(c.label), st["head"]) for c in t.columns]]
        for r in rows:
            body.append([Paragraph(escape(fmt_value(r.get(c.key), c.kind)), st["cell"]) for c in t.columns])
        lt = LongTable(body, colWidths=widths, repeatRows=1, hAlign="LEFT")
        style = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(HEAD)),
                 ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor(GRID)),
                 ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 1.5),
                 ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5), ("LEFTPADDING", (0, 0), (-1, -1), 3)]
        for i, c in enumerate(t.columns):
            if c.kind not in ("text", "ts"):
                style.append(("ALIGN", (i, 1), (i, -1), "RIGHT"))
        lt.setStyle(TableStyle(style))
        return lt

    for i, s in enumerate(report.sections):
        if i:
            story.append(PageBreak())
        story.append(P(s.title, "h1"))
        if s.summary:
            story.append(kv_table(s.summary))
        for n in s.notes:
            story += [Spacer(1, 2 * mm), P(n, "muted")]
        for ch in s.charts:
            story += [Spacer(1, 4 * mm), _pdf_chart(ch, avail, font)]
        for t in s.tables:
            head = [P(t.title, "h2")]
            if t.note:
                head.append(P(t.note, "muted"))
            if not t.rows:
                story.append(KeepTogether(head + [P("Tidak ada data dalam periode ini.", "muted")]))
                continue
            cut = len(t.rows) > PDF_MAX_ROWS or t.truncated
            story += head + [data_table(t)]
            if cut:
                story.append(P(f"Ditampilkan {min(len(t.rows), PDF_MAX_ROWS)} baris pertama; daftar lengkap ada di "
                               "export Excel/CSV.", "muted"))
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return out.getvalue(), filename(report, "pdf"), "application/pdf"


EXPORTERS = {"pdf": to_pdf, "xlsx": to_xlsx, "csv": to_csv}


def render(report: Report, fmt: str) -> tuple[bytes, str, str]:
    if fmt not in EXPORTERS:
        raise ValueError("format must be pdf, xlsx or csv")
    return EXPORTERS[fmt](report)
