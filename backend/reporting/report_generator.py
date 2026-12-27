"""Exportable incident reports in CSV, JSON, and styled PDF (with HTML fallback)."""

from __future__ import annotations

import csv
import html
import io
import json
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from backend.config import settings
from backend.engine.ml_detector import ml_detector
from backend.models import Alert, CaptureSession, ExportLog, ModelRun, SuspiciousIP

MITIGATION_RECOMMENDATIONS: dict[str, list[str]] = {
    "PortScan": [
        "Restrict exposed services using host/network firewalls and enforce least-privilege ingress rules.",
        "Enable port-scan rate limiting or fail2ban/IPS auto-quarantine for scanning source IPs.",
        "Segment sensitive internal subnets (databases, admin interfaces) behind VPN or jump hosts.",
    ],
    "SYNFlood": [
        "Enable TCP SYN cookies on perimeter routers, load balancers, and Linux hosts (`net.ipv4.tcp_syncookies=1`).",
        "Tune `net.ipv4.tcp_max_syn_backlog` and enforce per-source SYN rate limits.",
        "Apply BCP 38 / ingress anti-spoofing filters on network gateways.",
    ],
    "DoS": [
        "Enable upstream rate limiting and DDoS scrubbing/filtering for volumetric UDP and ICMP spikes.",
        "Drop unnecessary ICMP echo or apply strict rate limits on internet-facing interfaces.",
        "Verify resource isolation and auto-scaling thresholds on targeted application servers.",
    ],
    "DNSAnomaly": [
        "Inspect flagged domains in passive DNS logs and block confirmed tunneling/DGA domains at the resolver.",
        "Enforce split-horizon DNS and restrict outbound UDP/TCP port 53 to approved internal resolvers only.",
        "Apply DNS Response Policy Zones (RPZ) and rate-limit TXT/NULL/ANY queries.",
    ],
    "AnomalousTraffic": [
        "Review flow metadata and packet payloads for the flagged endpoints to rule out benign bursts.",
        "Correlate anomalous timestamps with host authentication, endpoint EDR, and firewall logs.",
    ],
}


def _gather_report_data(
    db: Session,
    session_id: int | None = None,
    severity: str | None = None,
    status: str | None = None,
) -> dict[str, Any]:
    session_obj = db.get(CaptureSession, session_id) if session_id else None

    alert_stmt = select(Alert).order_by(desc(Alert.timestamp))
    if session_id:
        alert_stmt = alert_stmt.where(Alert.session_id == session_id)
    if severity and severity != "all":
        alert_stmt = alert_stmt.where(Alert.severity == severity)
    if status and status != "all":
        alert_stmt = alert_stmt.where(Alert.status == status)
    alerts = list(db.scalars(alert_stmt).all())

    sev_counts = Counter(a.severity for a in alerts)
    type_counts = Counter(a.alert_type for a in alerts)
    src_counts = Counter(a.detection_source for a in alerts)

    top_ips = list(
        db.scalars(select(SuspiciousIP).order_by(desc(SuspiciousIP.risk_score)).limit(15)).all()
    )

    active_run = db.scalar(select(ModelRun).where(ModelRun.is_active.is_(True)).order_by(desc(ModelRun.trained_at)))
    ml_metrics = ml_detector.metrics or {}
    if active_run:
        ml_summary = {
            "dataset_source": active_run.dataset_source,
            "is_synthetic": active_run.is_synthetic,
            "rf_accuracy": active_run.rf_accuracy,
            "rf_precision_macro": active_run.rf_precision_macro,
            "rf_recall_macro": active_run.rf_recall_macro,
            "rf_f1_macro": active_run.rf_f1_macro,
            "sample_count": active_run.sample_count,
            "trained_at": active_run.trained_at.isoformat(),
        }
    else:
        ml_summary = {
            "dataset_source": ml_metrics.get("dataset_source", "synthetic_bootstrap"),
            "is_synthetic": bool(ml_metrics.get("is_synthetic", True)),
            "rf_accuracy": ml_metrics.get("rf_accuracy", 0.0),
            "rf_precision_macro": ml_metrics.get("rf_precision_macro", 0.0),
            "rf_recall_macro": ml_metrics.get("rf_recall_macro", 0.0),
            "rf_f1_macro": ml_metrics.get("rf_f1_macro", 0.0),
            "sample_count": ml_metrics.get("sample_count", 0),
            "trained_at": ml_metrics.get("trained_at"),
        }

    detected_types = sorted(set(a.alert_type for a in alerts))
    recommendations: list[dict[str, Any]] = []
    for t in detected_types or ["PortScan", "SYNFlood", "DoS", "DNSAnomaly"]:
        if t in MITIGATION_RECOMMENDATIONS:
            recommendations.append({"category": t, "actions": MITIGATION_RECOMMENDATIONS[t]})

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "filters": {"session_id": session_id, "severity": severity, "status": status},
        "session": (
            {
                "id": session_obj.id,
                "name": session_obj.name,
                "source_type": session_obj.source_type,
                "interface_or_file": session_obj.interface_or_file,
                "status": session_obj.status,
                "packet_count": session_obj.packet_count,
                "byte_count": session_obj.byte_count,
                "flow_count": session_obj.flow_count,
                "alert_count": session_obj.alert_count,
                "started_at": session_obj.started_at.isoformat(),
                "ended_at": session_obj.ended_at.isoformat() if session_obj.ended_at else None,
            }
            if session_obj
            else None
        ),
        "executive_summary": {
            "total_alerts": len(alerts),
            "severity_breakdown": {
                "Critical": sev_counts.get("Critical", 0),
                "High": sev_counts.get("High", 0),
                "Medium": sev_counts.get("Medium", 0),
                "Low": sev_counts.get("Low", 0),
            },
            "alert_types": dict(type_counts),
            "detection_sources": dict(src_counts),
            "unique_flagged_sources": len({a.src_ip for a in alerts}),
        },
        "top_suspicious_ips": [
            {
                "ip": ip.ip,
                "ip_scope": ip.ip_scope,
                "risk_score": ip.risk_score,
                "alert_count": ip.alert_count,
                "total_packets": ip.total_packets,
                "tag": ip.tag,
                "targeted_ports": json.loads(ip.targeted_ports_json or "[]"),
                "threat_types": json.loads(ip.threat_types_json or "{}"),
            }
            for ip in top_ips
        ],
        "alerts": [
            {
                "id": a.id,
                "session_id": a.session_id,
                "timestamp": a.timestamp.isoformat(),
                "severity": a.severity,
                "alert_type": a.alert_type,
                "detection_source": a.detection_source,
                "src_ip": a.src_ip,
                "dst_ip": a.dst_ip,
                "dst_port": a.dst_port,
                "rf_prediction": a.rf_prediction,
                "rf_confidence": a.rf_confidence,
                "if_anomaly_score": a.if_anomaly_score,
                "composite_score": a.composite_score,
                "status": a.status,
                "title": a.title,
                "explanation": a.explanation,
                "analyst_notes": a.analyst_notes,
            }
            for a in alerts
        ],
        "ml_metrics": ml_summary,
        "recommended_mitigations": recommendations,
    }


def _render_csv(data: dict[str, Any]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "id",
        "session_id",
        "timestamp",
        "severity",
        "alert_type",
        "detection_source",
        "src_ip",
        "dst_ip",
        "dst_port",
        "rf_prediction",
        "rf_confidence",
        "if_anomaly_score",
        "composite_score",
        "status",
        "title",
        "explanation",
        "analyst_notes",
    ])
    for a in data["alerts"]:
        writer.writerow([
            a["id"],
            a["session_id"],
            a["timestamp"],
            a["severity"],
            a["alert_type"],
            a["detection_source"],
            a["src_ip"],
            a["dst_ip"] or "",
            a["dst_port"] or "",
            a["rf_prediction"] or "",
            a["rf_confidence"] if a["rf_confidence"] is not None else "",
            a["if_anomaly_score"] if a["if_anomaly_score"] is not None else "",
            a["composite_score"],
            a["status"],
            a["title"],
            a["explanation"],
            a["analyst_notes"],
        ])
    return buf.getvalue().encode("utf-8")


def _render_pdf_reportlab(data: dict[str, Any]) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import (
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.55 * inch,
        rightMargin=0.55 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.55 * inch,
        title="NetSentinel Incident Report",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "NSTitle",
        parent=styles["Heading1"],
        fontSize=20,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "NSSub",
        parent=styles["Normal"],
        fontSize=9,
        textColor=colors.HexColor("#475569"),
        spaceAfter=14,
    )
    h2_style = ParagraphStyle(
        "NSH2",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "NSBody",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=11.5,
        textColor=colors.HexColor("#1e293b"),
    )
    small_style = ParagraphStyle(
        "NSSmall",
        parent=styles["Normal"],
        fontSize=7.2,
        leading=9.2,
        textColor=colors.HexColor("#1e293b"),
    )

    story: list[Any] = []
    story.append(Paragraph("NetSentinel — Defensive Security Incident Report", title_style))
    story.append(Paragraph(f"Generated: {data['generated_at']} | Defensive NIDS Evaluation & Incident Triage", subtitle_style))

    # Executive Summary
    es = data["executive_summary"]
    sb = es["severity_breakdown"]
    story.append(Paragraph("1. Executive Summary", h2_style))
    kpi_rows = [
        ["Total Alerts", "Critical", "High", "Medium", "Low", "Flagged Sources"],
        [
            str(es["total_alerts"]),
            str(sb["Critical"]),
            str(sb["High"]),
            str(sb["Medium"]),
            str(sb["Low"]),
            str(es["unique_flagged_sources"]),
        ],
    ]
    kpi_tbl = Table(kpi_rows, colWidths=[1.2 * inch] * 6)
    kpi_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#f8fafc")),
    ]))
    story.append(kpi_tbl)

    # Session Metadata
    if data["session"]:
        s = data["session"]
        story.append(Paragraph("2. Capture Session Metadata", h2_style))
        meta_rows = [
            ["Session Name", s["name"], "Source Type", s["source_type"]],
            ["Interface / File", s["interface_or_file"], "Status", s["status"]],
            ["Packets / Bytes", f"{s['packet_count']:,} / {s['byte_count']:,}", "Flows / Alerts", f"{s['flow_count']:,} / {s['alert_count']:,}"],
            ["Started At", s["started_at"], "Ended At", s["ended_at"] or "Active"],
        ]
        meta_tbl = Table(meta_rows, colWidths=[1.3 * inch, 2.35 * inch, 1.3 * inch, 2.35 * inch])
        meta_tbl.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
            ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#f1f5f9")),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("PADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(meta_tbl)

    # Top Suspicious IPs
    story.append(Paragraph("3. Top Suspicious IPs", h2_style))
    ip_rows = [["IP Address", "Scope", "Risk (0-100)", "Alerts", "Tag", "Threat Types"]]
    for ip in data["top_suspicious_ips"][:10]:
        t_summary = ", ".join(f"{k}:{v}" for k, v in (ip["threat_types"] or {}).items()) or "—"
        ip_rows.append([
            ip["ip"],
            ip["ip_scope"],
            f"{ip['risk_score']:.1f}",
            str(ip["alert_count"]),
            ip["tag"],
            t_summary[:42],
        ])
    if len(ip_rows) == 1:
        ip_rows.append(["No suspicious IPs recorded yet", "", "", "", "", ""])
    ip_tbl = Table(ip_rows, colWidths=[1.3 * inch, 0.8 * inch, 0.9 * inch, 0.65 * inch, 0.85 * inch, 2.8 * inch])
    ip_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7.8),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(ip_tbl)

    # Chronological Alert Log
    story.append(Paragraph("4. Chronological Alert Log", h2_style))
    alert_rows = [["Severity", "Type / Source", "Src -> Dst", "Scores", "Status", "Why Flagged"]]
    for a in data["alerts"][:60]:
        scores_txt = f"RF:{(a['rf_confidence'] or 0)*100:.0f}% IF:{(a['if_anomaly_score'] or 0):.2f}"
        route = f"{a['src_ip']} -> {a['dst_ip'] or '-'}"
        alert_rows.append([
            Paragraph(f"<b>{html.escape(a['severity'])}</b>", small_style),
            Paragraph(html.escape(f"{a['alert_type']} ({a['detection_source']})"), small_style),
            Paragraph(html.escape(route), small_style),
            Paragraph(html.escape(scores_txt), small_style),
            Paragraph(html.escape(a["status"]), small_style),
            Paragraph(html.escape((a["explanation"] or "")[:240]), small_style),
        ])
    if len(alert_rows) == 1:
        alert_rows.append([Paragraph("No alerts matched the selected filters.", small_style), "", "", "", "", ""])
    alert_tbl = Table(alert_rows, colWidths=[0.68 * inch, 1.05 * inch, 1.25 * inch, 0.85 * inch, 0.72 * inch, 2.75 * inch], repeatRows=1)
    alert_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 7.5),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
        ("PADDING", (0, 0), (-1, -1), 3.5),
    ]))
    story.append(alert_tbl)

    # ML Model Metrics
    ml = data["ml_metrics"]
    story.append(Paragraph("5. ML Model Evaluation Metrics", h2_style))
    badge_note = (
        "CAUTION: Trained on synthetic bootstrap data — metrics verify pipeline behavior and are NOT real-world benchmark scores."
        if ml["is_synthetic"]
        else f"Trained on imported external dataset: {ml['dataset_source']}."
    )
    story.append(Paragraph(html.escape(badge_note), body_style))
    story.append(Spacer(1, 5))
    ml_rows = [
        ["Dataset Source", "Samples", "Accuracy", "Macro Precision", "Macro Recall", "Macro F1"],
        [
            str(ml["dataset_source"]),
            str(ml["sample_count"]),
            f"{ml['rf_accuracy']:.4f}",
            f"{ml['rf_precision_macro']:.4f}",
            f"{ml['rf_recall_macro']:.4f}",
            f"{ml['rf_f1_macro']:.4f}",
        ],
    ]
    ml_tbl = Table(ml_rows, colWidths=[1.7 * inch, 0.8 * inch, 1.1 * inch, 1.25 * inch, 1.2 * inch, 1.25 * inch])
    ml_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 4.5),
    ]))
    story.append(ml_tbl)

    # Defensive Mitigations
    story.append(Paragraph("6. Recommended Defensive Mitigations", h2_style))
    for rec in data["recommended_mitigations"]:
        story.append(Paragraph(f"<b>{html.escape(rec['category'])}</b>", body_style))
        for action in rec["actions"]:
            story.append(Paragraph(f"• {html.escape(action)}", small_style))
        story.append(Spacer(1, 4))

    doc.build(story)
    return buf.getvalue()


def _render_html_fallback(data: dict[str, Any]) -> bytes:
    es = data["executive_summary"]
    sb = es["severity_breakdown"]
    rows_html = "".join(
        f"<tr><td>{html.escape(a['severity'])}</td><td>{html.escape(a['alert_type'])}</td>"
        f"<td>{html.escape(a['src_ip'])}</td><td>{html.escape(a['dst_ip'] or '')}</td>"
        f"<td>{html.escape(a['explanation'])}</td></tr>"
        for a in data["alerts"][:100]
    )
    doc = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>NetSentinel Incident Report</title>
<style>body{{font-family:system-ui,sans-serif;padding:24px;color:#0f172a}}table{{width:100%;border-collapse:collapse;margin-top:12px}}th,td{{border:1px solid #cbd5e1;padding:6px;font-size:12px;text-align:left}}th{{background:#0f172a;color:#fff}}</style>
</head><body>
<h1>NetSentinel Incident Report</h1>
<p>Generated: {html.escape(data['generated_at'])}</p>
<p>Total Alerts: <b>{es['total_alerts']}</b> | Critical: {sb['Critical']} | High: {sb['High']} | Medium: {sb['Medium']} | Low: {sb['Low']}</p>
<table><thead><tr><th>Severity</th><th>Type</th><th>Source IP</th><th>Destination IP</th><th>Why Flagged</th></tr></thead>
<tbody>{rows_html}</tbody></table></body></html>"""
    return doc.encode("utf-8")


def generate_report(
    db: Session,
    fmt: str,
    session_id: int | None = None,
    severity: str | None = None,
    status: str | None = None,
) -> tuple[ExportLog, str]:
    """Generate a CSV/JSON/PDF report, save to export_dir, and log in export_logs."""
    requested_fmt = fmt.lower().strip()
    if requested_fmt not in ("csv", "json", "pdf"):
        raise ValueError("Format must be one of: csv, json, pdf.")

    data = _gather_report_data(db, session_id=session_id, severity=severity, status=status)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    short_id = uuid.uuid4().hex[:6]

    actual_fmt = requested_fmt
    if requested_fmt == "csv":
        content = _render_csv(data)
        media_type = "text/csv"
    elif requested_fmt == "json":
        content = json.dumps(data, indent=2, default=str).encode("utf-8")
        media_type = "application/json"
    else:
        try:
            content = _render_pdf_reportlab(data)
            media_type = "application/pdf"
        except Exception:
            actual_fmt = "html"
            content = _render_html_fallback(data)
            media_type = "text/html"

    file_name = f"netsentinel_report_{stamp}_{short_id}.{actual_fmt}"
    file_path = (settings.export_path / file_name).resolve()
    file_path.write_bytes(content)

    log_entry = ExportLog(
        session_id=session_id,
        format=actual_fmt,
        file_name=file_name,
        file_path=str(file_path),
        file_size_bytes=len(content),
        record_count=len(data["alerts"]),
        filters_json=json.dumps({"session_id": session_id, "severity": severity, "status": status}),
    )
    db.add(log_entry)
    db.commit()
    db.refresh(log_entry)
    return log_entry, media_type
