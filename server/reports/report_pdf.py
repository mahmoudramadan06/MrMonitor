"""Fleet report engine: device selection, period presets, designed PDF output.

Data comes only from recorded rows. Layout uses platypus (flowables) so text
wraps instead of clipping, tables paginate, and every page carries the brand
header and a page number.
"""
from __future__ import annotations

import io
from datetime import datetime, timedelta, timezone
from typing import Any

from reportlab.graphics.charts.lineplots import LinePlot
from reportlab.graphics.shapes import Drawing, String
from reportlab.graphics.widgets.markers import makeMarker
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle)
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import Alert, Device, DeviceEvent, MetricSample

BRAND = colors.HexColor("#1a3a5c")
ACCENT = colors.HexColor("#2e86ab")
LIGHT = colors.HexColor("#eef3f8")
WARN = colors.HexColor("#b3261e")

PERIOD_PRESETS: dict[str, int] = {
    "1d": 1, "3d": 3, "1w": 7, "2w": 14,
    "1m": 30, "3m": 90, "6m": 180,
}

H1 = ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=18, leading=22, textColor=BRAND, spaceAfter=4 * mm)
H2 = ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=12, textColor=BRAND,
                    spaceBefore=5 * mm, spaceAfter=2 * mm)
BODY = ParagraphStyle("body", fontName="Helvetica", fontSize=9, leading=12)
SMALL = ParagraphStyle("small", fontName="Helvetica", fontSize=7.5, leading=10,
                       textColor=colors.HexColor("#555555"))
CELL = ParagraphStyle("cell", fontName="Helvetica", fontSize=8, leading=10)


def resolve_window(period: str = "1d", start: str | None = None, end: str | None = None,
                   now: datetime | None = None) -> tuple[datetime, datetime, str]:
    """(start_utc, end_utc, label) for a preset or a custom ISO range."""
    now = now or datetime.now(timezone.utc)
    if period == "custom":
        if not start or not end:
            raise ValueError("custom period needs start and end (ISO dates)")
        s = datetime.fromisoformat(start).replace(tzinfo=timezone.utc) if "T" not in start else datetime.fromisoformat(start).astimezone(timezone.utc)
        e = datetime.fromisoformat(end).replace(tzinfo=timezone.utc) if "T" not in end else datetime.fromisoformat(end).astimezone(timezone.utc)
        if e <= s:
            raise ValueError("end must be after start")
        if e > now + timedelta(minutes=5):
            raise ValueError("end cannot be in the future")
        return s, e, f"{s.date().isoformat()} to {e.date().isoformat()}"
    days = PERIOD_PRESETS.get(period)
    if days is None:
        raise ValueError(f"unknown period '{period}'; use one of {sorted(PERIOD_PRESETS)} or custom")
    return now - timedelta(days=days), now, f"last {days} day{'s' if days > 1 else ''}"


def collect_report_data(session: Session, device_ids: list[str] | None,
                        start: datetime, end: datetime,
                        include_file_events: bool = True) -> dict[str, Any]:
    devices = session.scalars(select(Device).where(Device.revoked.is_(False)).order_by(Device.hostname)).all()
    if device_ids:
        wanted = set(device_ids)
        devices = [d for d in devices if d.id in wanted]
    ids = [d.id for d in devices]
    names = {d.id: (d.display_name or d.hostname) for d in devices}

    samples = session.scalars(select(MetricSample).where(
        MetricSample.received_at >= start, MetricSample.received_at < end,
        MetricSample.device_id.in_(ids))).all() if ids else []
    events = session.scalars(select(DeviceEvent).where(
        DeviceEvent.received_at >= start, DeviceEvent.received_at < end,
        DeviceEvent.device_id.in_(ids)).order_by(DeviceEvent.received_at)).all() if ids else []
    if not include_file_events:  # RBAC (spec 10.11): file/USB data needs can_view_file_events
        events = [e for e in events if not (e.event_type.startswith("file_") or e.event_type.startswith("usb"))]
    alerts = session.scalars(select(Alert).where(
        Alert.opened_at >= start, Alert.opened_at < end,
        Alert.device_id.in_(ids)).order_by(Alert.opened_at)).all() if ids else []

    span_s = max(1.0, (end - start).total_seconds())
    bucket_s = max(3600.0, span_s / 48)

    by_device: dict[str, dict[str, Any]] = {}
    series: dict[int, list[tuple[float, float]]] = {}
    for s in samples:
        d = by_device.setdefault(s.device_id, {"n": 0, "cpu_sum": 0.0, "cpu_max": 0.0,
                                               "ram_sum": 0.0, "ram_max": 0.0, "disk_max": 0.0})
        d["n"] += 1
        if s.cpu is not None:
            d["cpu_sum"] += s.cpu; d["cpu_max"] = max(d["cpu_max"], s.cpu)
        if s.ram is not None:
            d["ram_sum"] += s.ram; d["ram_max"] = max(d["ram_max"], s.ram)
        if s.disk is not None:
            d["disk_max"] = max(d["disk_max"], s.disk)
        if s.cpu is not None and s.ram is not None:
            ts = s.received_at
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            b = int((ts - start).total_seconds() // bucket_s)
            series.setdefault(b, []).append((s.cpu, s.ram))

    rows = []
    for dev_id, agg in by_device.items():
        n = max(1, agg["n"])
        rows.append({"device": names.get(dev_id, dev_id), "samples": agg["n"],
                     "cpu_avg": round(agg["cpu_sum"] / n, 1), "cpu_max": round(agg["cpu_max"], 1),
                     "ram_avg": round(agg["ram_sum"] / n, 1), "ram_max": round(agg["ram_max"], 1),
                     "disk_max": round(agg["disk_max"], 1)})
    rows.sort(key=lambda r: -r["cpu_max"])

    chart = []
    for b in sorted(series):
        pts = series[b]
        t = start + timedelta(seconds=b * bucket_s + bucket_s / 2)
        chart.append((t, round(sum(p[0] for p in pts) / len(pts), 1),
                      round(sum(p[1] for p in pts) / len(pts), 1)))

    covered = {s.device_id for s in samples}
    return {
        "devices_total": len(devices),
        "devices_reporting": len(covered),
        "devices_silent": [names[d.id] for d in devices if d.id not in covered],
        "device_names": [names[d.id] for d in devices],
        "samples_total": len(samples),
        "per_device": rows[:25],
        "chart": chart,
        "chart_bucket_hours": round(bucket_s / 3600, 1),
        "incidents": [{"ts": e.received_at, "device": names.get(e.device_id, e.device_id),
                       "type": e.event_type, "severity": e.severity} for e in events[:60]],
        "alerts": [{"ts": a.opened_at, "device": names.get(a.device_id, a.device_id or "-"),
                    "rule": a.rule, "severity": a.severity, "state": a.state} for a in alerts[:60]],
        "truncated": len(events) > 60 or len(alerts) > 60 or len(rows) > 25,
    }


def _chart_drawing(chart: list[tuple], bucket_hours: float) -> Drawing | None:
    if len(chart) < 2:
        return None
    w, h = 170 * mm, 55 * mm
    d = Drawing(w, h)
    plot = LinePlot()
    plot.x, plot.y, plot.width, plot.height = 12 * mm, 10 * mm, w - 20 * mm, h - 22 * mm
    cpu = [(i, p[1]) for i, p in enumerate(chart)]
    ram = [(i, p[2]) for i, p in enumerate(chart)]
    plot.data = [cpu, ram]
    plot.lines[0].strokeColor = ACCENT
    plot.lines[1].strokeColor = WARN
    plot.lines[0].strokeWidth = 1.5
    plot.lines[1].strokeWidth = 1.5
    plot.lines.symbol = makeMarker("FilledCircle")
    plot.lines.symbol.size = 2
    plot.yValueAxis.valueMin = 0
    plot.yValueAxis.valueMax = 100
    plot.yValueAxis.valueStep = 25
    plot.xValueAxis.valueMin = 0
    plot.xValueAxis.valueMax = max(1, len(chart) - 1)
    plot.xValueAxis.valueStep = max(1, (len(chart) - 1) // 6)
    d.add(plot)
    d.add(String(12 * mm, h - 7 * mm, "CPU avg %", fontSize=7, fillColor=ACCENT))
    d.add(String(30 * mm, h - 7 * mm, "RAM avg %", fontSize=7, fillColor=WARN))
    d.add(String(w - 55 * mm, h - 7 * mm,
                 f"each point = {bucket_hours}h bucket, fleet average", fontSize=7,
                 fillColor=colors.HexColor("#555555")))
    d.add(String(12 * mm, 2 * mm, chart[0][0].strftime("%Y-%m-%d %H:%M"), fontSize=7,
                 fillColor=colors.HexColor("#555555")))
    d.add(String(w - 38 * mm, 2 * mm, chart[-1][0].strftime("%Y-%m-%d %H:%M"), fontSize=7,
                 fillColor=colors.HexColor("#555555")))
    return d


def build_report_pdf(data: dict[str, Any], start: datetime, end: datetime,
                     label: str, tz_name: str = "Africa/Cairo") -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=24 * mm, bottomMargin=16 * mm,
                            title="MrMonitor Fleet Report", author="MrMonitor")

    def on_page(canv, _doc):
        canv.saveState()
        canv.setFillColor(BRAND)
        canv.rect(0, A4[1] - 14 * mm, A4[0], 14 * mm, stroke=0, fill=1)
        canv.setFillColor(colors.white)
        canv.setFont("Helvetica-Bold", 11)
        canv.drawString(18 * mm, A4[1] - 9 * mm, "MrMonitor")
        canv.setFont("Helvetica", 8)
        canv.drawRightString(A4[0] - 18 * mm, A4[1] - 9 * mm, "Fleet Report")
        canv.setFillColor(colors.HexColor("#777777"))
        canv.setFont("Helvetica", 7.5)
        canv.drawString(18 * mm, 9 * mm, f"Window: {label}  |  times shown in UTC, schedule timezone {tz_name}")
        canv.drawRightString(A4[0] - 18 * mm, 9 * mm, f"page {canv.getPageNumber()}")
        canv.restoreState()

    story: list[Any] = []
    story.append(Paragraph("Fleet Report", H1))
    story.append(Paragraph(f"Period: {label}. Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')} UTC. "
                           f"Devices in scope: {', '.join(data['device_names'][:12]) or 'none'}"
                           f"{' and more' if len(data['device_names']) > 12 else ''}.", SMALL))
    story.append(Spacer(1, 3 * mm))

    summary = Table([
        ["Devices in scope", "Reporting", "Silent", "Metric samples", "Alerts", "Incidents"],
        [str(data["devices_total"]), str(data["devices_reporting"]),
         str(len(data["devices_silent"])), str(data["samples_total"]),
         str(len(data["alerts"])), str(len(data["incidents"]))],
    ], colWidths=[32 * mm, 24 * mm, 20 * mm, 30 * mm, 20 * mm, 24 * mm])
    summary.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), BRAND),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("BACKGROUND", (0, 1), (-1, 1), LIGHT),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#c8d4e0")),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    story.append(summary)
    if data["devices_silent"]:
        story.append(Spacer(1, 2 * mm))
        story.append(Paragraph("<b>Silent devices</b> (no samples in window): "
                               + ", ".join(data["devices_silent"][:20]), BODY))

    drawing = _chart_drawing(data["chart"], data["chart_bucket_hours"])
    if drawing is not None:
        story.append(Paragraph("Load over the period", H2))
        story.append(drawing)

    story.append(Paragraph("Per-device load", H2))
    if not data["per_device"]:
        story.append(Paragraph("No metric samples recorded in this window.", BODY))
    else:
        header = ["Device", "Samples", "CPU avg", "CPU max", "RAM avg", "RAM max", "Disk max"]
        body = [[Paragraph(r["device"], CELL), str(r["samples"]),
                 f"{r['cpu_avg']}%", f"{r['cpu_max']}%", f"{r['ram_avg']}%",
                 f"{r['ram_max']}%", f"{r['disk_max']}%"] for r in data["per_device"]]
        t = Table([header] + body, colWidths=[46 * mm, 18 * mm, 20 * mm, 20 * mm, 20 * mm, 20 * mm, 20 * mm],
                  repeatRows=1)
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), BRAND),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#c8d4e0")),
            ("ALIGN", (1, 0), (-1, -1), "CENTER"),
            ("TOPPADDING", (0, 0), (-1, -1), 2.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
        ]
        for i in range(len(body)):
            if i % 2 == 1:
                style.append(("BACKGROUND", (0, i + 1), (-1, i + 1), LIGHT))
        t.setStyle(TableStyle(style))
        story.append(t)

    story.append(Paragraph(f"Alerts ({len(data['alerts'])})", H2))
    if not data["alerts"]:
        story.append(Paragraph("No alerts raised in this window.", BODY))
    else:
        rows = [[Paragraph(a["ts"].strftime("%Y-%m-%d %H:%M"), CELL), Paragraph(a["device"], CELL),
                 Paragraph(a["rule"], CELL), Paragraph(a["severity"], CELL), Paragraph(a["state"], CELL)]
                for a in data["alerts"]]
        t = Table([["Time (UTC)", "Device", "Rule", "Severity", "State"]] + rows,
                  colWidths=[30 * mm, 50 * mm, 40 * mm, 24 * mm, 24 * mm], repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), BRAND), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#c8d4e0")),
            ("TOPPADDING", (0, 0), (-1, -1), 2.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
        ]))
        story.append(t)

    story.append(Paragraph(f"Incidents ({len(data['incidents'])})", H2))
    if not data["incidents"]:
        story.append(Paragraph("No incidents recorded in this window.", BODY))
    else:
        rows = [[Paragraph(e["ts"].strftime("%Y-%m-%d %H:%M"), CELL), Paragraph(e["device"], CELL),
                 Paragraph(e["type"], CELL), Paragraph(e["severity"], CELL)]
                for e in data["incidents"]]
        t = Table([["Time (UTC)", "Device", "Event", "Severity"]] + rows,
                  colWidths=[30 * mm, 60 * mm, 50 * mm, 28 * mm], repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), BRAND), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#c8d4e0")),
            ("TOPPADDING", (0, 0), (-1, -1), 2.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
        ]))
        story.append(t)

    story.append(Paragraph("Scope notes", H2))
    story.append(Paragraph(
        "Numbers are computed only from samples and events recorded in this window; "
        "periods with no samples are reported as silent, never interpolated. "
        "Chart points are fleet averages per time bucket.", SMALL))
    if data["truncated"]:
        story.append(Paragraph(
            "Some lists were truncated (25 devices / 60 alerts / 60 incidents); "
            "narrow the device selection or period for the full record.", SMALL))

    doc.build(story, onFirstPage=on_page, onLaterPages=on_page)
    return buf.getvalue()
