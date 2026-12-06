"""
PDF report generator for THREATGUARD using ReportLab.

Generates a downloadable PDF report containing:
  - Website URL, user account, and scan metadata
  - Executive summary & overall posture rating
  - Security, Privacy and Trust scores
  - Before vs After quality comparison (if a previous scan exists)
  - Severity distribution
  - All findings sorted by severity with evidence, impact, and recommendations
  - AI explanations (if available)
  - Scoring methodology note
"""
from __future__ import annotations

import html
import os
from datetime import datetime
from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from utils.helpers import ensure_outputs_dir, format_datetime, report_filename, severity_order

_NAVY = colors.HexColor("#0D1B2A")
_BLUE = colors.HexColor("#1E90FF")
_GREEN = colors.HexColor("#00C851")
_AMBER = colors.HexColor("#D97706")
_ORANGE = colors.HexColor("#FF8C00")
_RED = colors.HexColor("#FF4444")
_LIGHT_GREY = colors.HexColor("#F0F4F8")
_DARK_GREY = colors.HexColor("#4A5568")
_WHITE = colors.white

_SEVERITY_COLORS = {
    "Critical": _RED,
    "High": _ORANGE,
    "Medium": _AMBER,
    "Low": _BLUE,
    "Informational": colors.HexColor("#2E7D32"),
}


def _esc(val: object) -> str:
    """Escape XML/HTML characters so ReportLab Paragraph never fails on raw evidence."""
    if val is None:
        return ""
    return html.escape(str(val), quote=False)


def generate_pdf_report(
    url: str,
    scan_id: int,
    scan_date: datetime,
    security_score: float,
    privacy_score: float,
    trust_score: float,
    findings: list[dict],
    ai_explanations: dict[int, str] | None = None,
    username: str | None = None,
    user_email: str | None = None,
    scan_duration: float | None = None,
    comparison: dict | None = None,
) -> str:
    """
    Generate a PDF report and save it to the outputs/ directory.
    Returns the absolute path to the generated PDF.
    """
    out_dir = ensure_outputs_dir()
    filename = report_filename(url, scan_id)
    filepath = os.path.join(out_dir, filename)

    sorted_findings = sorted(
        findings,
        key=lambda f: severity_order(f.get("severity", "Informational")),
    )

    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
        leftMargin=2 * cm,
        rightMargin=2 * cm,
        title=f"ThreatGuard Report - {url}",
        author="THREATGUARD Security Analysis System",
    )

    styles = _build_styles()
    story = []

    # Cover & Metadata
    story.append(Spacer(1, 0.3 * cm))
    story.append(Paragraph("THREATGUARD", styles["title"]))
    story.append(Paragraph("Website Security &amp; Privacy Analysis Report", styles["subtitle"]))
    story.append(HRFlowable(width="100%", thickness=2, color=_BLUE, spaceAfter=12))
    story.append(Spacer(1, 0.3 * cm))

    meta = [
        ["Target Website", Paragraph(_esc(url), styles["table_val"])],
        ["Scan ID", f"#{scan_id}"],
        ["Scan Date", format_datetime(scan_date)],
        ["Scan Duration", f"{scan_duration:.2f}s" if scan_duration is not None else "N/A"],
        ["Report Generated", format_datetime(datetime.utcnow())],
        ["Overall Rating", f"{_score_label(trust_score)} ({trust_score:.1f} / 100)"],
        ["Total Findings", str(len(sorted_findings))],
    ]
    if username:
        user_label = f"{username} ({user_email})" if user_email else username
        meta.insert(2, ["Prepared For", Paragraph(_esc(user_label), styles["table_val"])])

    meta_table = Table(meta, colWidths=[4.2 * cm, 12.8 * cm])
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), _LIGHT_GREY),
        ("TEXTCOLOR", (0, 0), (0, -1), _NAVY),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [_WHITE, _LIGHT_GREY]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E0")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 0.7 * cm))

    # Executive Summary
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    sec_count = 0
    priv_count = 0
    for f in sorted_findings:
        sev = f.get("severity", "Informational")
        if sev in sev_counts:
            sev_counts[sev] += 1
        if f.get("category") == "privacy":
            priv_count += 1
        else:
            sec_count += 1

    actionable_count = (
        sev_counts["Critical"] + sev_counts["High"] + sev_counts["Medium"] + sev_counts["Low"]
    )
    story.append(Paragraph("Executive Summary", styles["section_heading"]))
    story.append(HRFlowable(width="100%", thickness=1, color=_BLUE, spaceAfter=8))
    summary_text = (
        f"This passive security and privacy assessment of <b>{_esc(url)}</b> identified "
        f"<b>{len(sorted_findings)}</b> total check results ({sec_count} security, {priv_count} privacy), "
        f"including <b>{actionable_count}</b> actionable findings "
        f"({sev_counts['Critical']} Critical, {sev_counts['High']} High, "
        f"{sev_counts['Medium']} Medium, {sev_counts['Low']} Low). "
        f"The website achieved an overall Trust Score of <b>{trust_score:.1f}/100</b> "
        f"(<b>{_score_label(trust_score)}</b>)."
    )
    story.append(Paragraph(summary_text, styles["body"]))
    story.append(Spacer(1, 0.5 * cm))

    # Score Summary
    story.append(Paragraph("Score Summary", styles["section_heading"]))
    story.append(HRFlowable(width="100%", thickness=1, color=_BLUE, spaceAfter=8))

    score_data = [
        ["Score Type", "Score", "Rating"],
        ["Security Score", f"{security_score:.1f} / 100", _score_label(security_score)],
        ["Privacy Score", f"{privacy_score:.1f} / 100", _score_label(privacy_score)],
        ["Trust Score", f"{trust_score:.1f} / 100", _score_label(trust_score)],
    ]
    score_table = Table(score_data, colWidths=[6 * cm, 5 * cm, 6 * cm])
    score_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), _NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), _WHITE),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 11),
        ("ALIGN", (1, 0), (2, -1), "CENTER"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [_WHITE, _LIGHT_GREY]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E0")),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(score_table)
    story.append(Spacer(1, 0.4 * cm))
    story.append(Paragraph(
        "<i>Note: These are heuristic posture scores calculated from detected findings "
        "using deterministic rules. They are not formal security guarantees.</i>",
        styles["note"],
    ))
    story.append(Spacer(1, 0.6 * cm))

    # Before vs After Quality Comparison (when a previous scan exists for the same site)
    if comparison and not comparison.get("error"):
        old_s = comparison.get("old_scan", {})
        new_s = comparison.get("new_scan", {})
        sec_d = comparison.get("security_delta", 0)
        priv_d = comparison.get("privacy_delta", 0)
        trust_d = comparison.get("trust_delta", 0)

        story.append(Paragraph("Before vs After Quality Comparison", styles["section_heading"]))
        story.append(HRFlowable(width="100%", thickness=1, color=_BLUE, spaceAfter=8))
        if comparison.get("quality_summary"):
            story.append(Paragraph(_esc(comparison["quality_summary"]), styles["body"]))
            story.append(Spacer(1, 0.2 * cm))

        comp_data = [
            ["Metric", f"Before (Scan #{old_s.get('id', '-')})", f"After (Scan #{new_s.get('id', '-')})", "Change"],
            ["Security Score", f"{old_s.get('security_score', 0):.1f}", f"{new_s.get('security_score', 0):.1f}", f"{sec_d:+.1f}"],
            ["Privacy Score", f"{old_s.get('privacy_score', 0):.1f}", f"{new_s.get('privacy_score', 0):.1f}", f"{priv_d:+.1f}"],
            ["Trust Score", f"{old_s.get('trust_score', 0):.1f}", f"{new_s.get('trust_score', 0):.1f}", f"{trust_d:+.1f}"],
            ["Total Findings", str(old_s.get("total_findings", 0)), str(new_s.get("total_findings", 0)), f"{comparison.get('findings_delta', 0):+d}"],
            ["Resolved / New Issues", "-", "-", f"{comparison.get('resolved_issues_count', 0)} fixed / {comparison.get('new_issues_count', 0)} new"],
        ]
        comp_table = Table(comp_data, colWidths=[4.5 * cm, 4.0 * cm, 4.0 * cm, 4.5 * cm])
        comp_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), _NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), _WHITE),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("ALIGN", (1, 0), (-1, -1), "CENTER"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [_WHITE, _LIGHT_GREY]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E0")),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(comp_table)
        story.append(Spacer(1, 0.6 * cm))

    # Severity Distribution
    story.append(Paragraph("Severity Distribution", styles["section_heading"]))
    story.append(HRFlowable(width="100%", thickness=1, color=_BLUE, spaceAfter=8))

    sev_data = [["Severity", "Count"]] + [
        [sev, str(cnt)] for sev, cnt in sev_counts.items()
    ]
    sev_table = Table(sev_data, colWidths=[8 * cm, 9 * cm])
    sev_colors_style = []
    for i, (sev, _) in enumerate(sev_counts.items(), start=1):
        c = _SEVERITY_COLORS.get(sev, _DARK_GREY)
        sev_colors_style.append(("TEXTCOLOR", (0, i), (0, i), c))
        sev_colors_style.append(("FONTNAME", (0, i), (0, i), "Helvetica-Bold"))

    sev_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), _NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), _WHITE),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("ALIGN", (1, 0), (1, -1), "CENTER"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [_WHITE, _LIGHT_GREY]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E0")),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ] + sev_colors_style))
    story.append(sev_table)
    story.append(PageBreak())

    # Detailed Findings
    story.append(Paragraph("Detailed Findings", styles["section_heading"]))
    story.append(HRFlowable(width="100%", thickness=1, color=_BLUE, spaceAfter=12))

    if not sorted_findings:
        story.append(Paragraph("No findings detected in this scan.", styles["body"]))
    else:
        for idx, finding in enumerate(sorted_findings, start=1):
            sev = finding.get("severity", "Informational")
            sev_color = _SEVERITY_COLORS.get(sev, _DARK_GREY)

            story.append(Paragraph(
                f"<b>#{idx} - {_esc(finding.get('finding_name', 'Unknown Finding'))}</b>",
                styles["finding_title"],
            ))

            meta_row = [
                ["Category", str(finding.get("category", "")).title()],
                ["Severity", sev],
                ["Confidence", str(finding.get("confidence", ""))],
            ]
            meta_mini = Table(meta_row, colWidths=[3.5 * cm, 13.5 * cm])
            meta_mini.setStyle(TableStyle([
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("TEXTCOLOR", (1, 1), (1, 1), sev_color),
                ("FONTNAME", (1, 1), (1, 1), "Helvetica-Bold"),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]))
            story.append(meta_mini)
            story.append(Spacer(1, 0.2 * cm))

            if finding.get("evidence"):
                story.append(Paragraph("<b>Evidence:</b>", styles["field_label"]))
                story.append(Paragraph(_esc(str(finding["evidence"])[:600]), styles["evidence"]))

            if finding.get("impact"):
                story.append(Paragraph("<b>Business Impact:</b>", styles["field_label"]))
                story.append(Paragraph(_esc(str(finding["impact"])[:400]), styles["body"]))

            if finding.get("recommendation"):
                story.append(Paragraph("<b>Recommended Fix:</b>", styles["field_label"]))
                story.append(Paragraph(_esc(str(finding["recommendation"])[:400]), styles["body"]))

            ai_text = finding.get("ai_explanation") or (
                ai_explanations.get(idx - 1) if ai_explanations else ""
            )
            if ai_text and "not available" not in ai_text.lower()[:30]:
                story.append(Paragraph("<b>AI Explanation:</b>", styles["field_label"]))
                story.append(Paragraph(_esc(ai_text[:800]), styles["ai_text"]))

            story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#CBD5E0"), spaceAfter=8))
            story.append(Spacer(1, 0.25 * cm))

    # Methodology & Footer
    story.append(PageBreak())
    story.append(Spacer(1, 1.5 * cm))
    story.append(Paragraph("THREATGUARD - Scoring Methodology", styles["section_heading"]))
    story.append(HRFlowable(width="100%", thickness=1, color=_BLUE, spaceAfter=8))
    methodology_text = """
    <b>Security Score</b> = 100 - Sum(security finding penalties)<br/>
    <b>Privacy Score</b> = 100 - Sum(privacy finding penalties)<br/>
    <b>Trust Score</b> = (Security Score x 0.5) + (Privacy Score x 0.5)<br/><br/>
    Penalty values: Critical=25, High=15, Medium=8, Low=3, Informational=0.<br/>
    Scores are capped at 0 (minimum) and 100 (maximum).<br/><br/>
    These scores are heuristic indicators of security posture based on passive,
    read-only checks. They are not a guarantee of security and should not replace
    a professional security audit.
    """
    story.append(Paragraph(methodology_text, styles["body"]))

    story.append(Spacer(1, 1.5 * cm))
    story.append(Paragraph(
        f"Generated by THREATGUARD on {format_datetime(datetime.utcnow())}  |  "
        "This report is for educational and informational purposes only.",
        styles["footer"],
    ))

    doc.build(story)

    with open(filepath, "wb") as f:
        f.write(buffer.getvalue())

    return filepath


def _build_styles() -> dict:
    getSampleStyleSheet()
    styles = {}

    styles["title"] = ParagraphStyle(
        "title", fontSize=28, fontName="Helvetica-Bold",
        textColor=_NAVY, alignment=TA_CENTER, spaceAfter=4,
    )
    styles["subtitle"] = ParagraphStyle(
        "subtitle", fontSize=12, fontName="Helvetica",
        textColor=_DARK_GREY, alignment=TA_CENTER, spaceAfter=12,
    )
    styles["section_heading"] = ParagraphStyle(
        "section_heading", fontSize=14, fontName="Helvetica-Bold",
        textColor=_NAVY, spaceAfter=4, spaceBefore=14,
    )
    styles["finding_title"] = ParagraphStyle(
        "finding_title", fontSize=11, fontName="Helvetica-Bold",
        textColor=_NAVY, spaceAfter=4, spaceBefore=10,
    )
    styles["field_label"] = ParagraphStyle(
        "field_label", fontSize=9, fontName="Helvetica-Bold",
        textColor=_DARK_GREY, spaceAfter=2, spaceBefore=4,
    )
    styles["body"] = ParagraphStyle(
        "body", fontSize=9, fontName="Helvetica",
        textColor=colors.HexColor("#2D3748"), spaceAfter=4, leading=14,
    )
    styles["table_val"] = ParagraphStyle(
        "table_val", fontSize=10, fontName="Helvetica",
        textColor=_NAVY, leading=13,
    )
    styles["evidence"] = ParagraphStyle(
        "evidence", fontSize=8, fontName="Courier",
        textColor=colors.HexColor("#2D3748"),
        backColor=_LIGHT_GREY, spaceAfter=4, leading=12,
        leftIndent=8, rightIndent=8,
    )
    styles["ai_text"] = ParagraphStyle(
        "ai_text", fontSize=9, fontName="Helvetica-Oblique",
        textColor=colors.HexColor("#2B4162"), spaceAfter=4, leading=14,
        backColor=colors.HexColor("#EBF4FF"),
        leftIndent=6, rightIndent=6,
    )
    styles["note"] = ParagraphStyle(
        "note", fontSize=8, fontName="Helvetica-Oblique",
        textColor=_DARK_GREY, alignment=TA_LEFT,
    )
    styles["footer"] = ParagraphStyle(
        "footer", fontSize=8, fontName="Helvetica",
        textColor=_DARK_GREY, alignment=TA_CENTER,
    )

    return styles


def _score_label(score: float) -> str:
    if score >= 80:
        return "Good"
    elif score >= 60:
        return "Fair"
    elif score >= 40:
        return "Poor"
    else:
        return "Critical Risk"
