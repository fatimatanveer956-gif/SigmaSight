"""
SigmaSight Reports Engine
Generates downloadable reports in PDF, JSON, and CSV formats.
"""
import os
import json
import csv
import io
from datetime import datetime
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT


def load_data():
    """Load all analysis data."""
    data = {"coverage": None, "rules": [], "mitre": {}}
    try:
        with open("coverage_report.json", "r", encoding="utf-8") as f:
            data["coverage"] = json.load(f)
    except FileNotFoundError:
        pass

    try:
        with open("mapped_rules.json", "r", encoding="utf-8") as f:
            data["rules"] = json.load(f)
    except FileNotFoundError:
        pass

    try:
        with open("mitre_tactics.json", "r", encoding="utf-8") as f:
            data["mitre"] = json.load(f)
    except FileNotFoundError:
        pass

    return data


def data_available():
    """Check if analysis data is available."""
    return os.path.exists("coverage_report.json") and os.path.exists("mapped_rules.json")


def get_report_stats():
    """Get key stats for the reports page display."""
    data = load_data()
    if not data["coverage"]:
        return None

    coverage = data["coverage"]
    rules = data["rules"]
    mitre = data["mitre"]

    technique_counts = coverage.get("technique_counts", {})
    covered = sum(1 for tid in mitre if tid in technique_counts)

    return {
        "total_rules": len(rules),
        "total_techniques": len(mitre),
        "covered_techniques": covered,
        "coverage_percent": round((covered / len(mitre) * 100), 1) if mitre else 0,
        "tactic_counts": coverage.get("tactic_counts", {}),
        "invalid_ids_count": len(coverage.get("invalid_ids", {})),
        "generated_at": datetime.now().strftime("%B %d, %Y at %I:%M %p"),
    }


def generate_pdf_report():
    """Generate PDF coverage report. Returns BytesIO buffer."""
    data = load_data()
    if not data["coverage"]:
        return None

    coverage = data["coverage"]
    rules = data["rules"]
    mitre = data["mitre"]

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        leftMargin=0.7 * inch,
        rightMargin=0.7 * inch,
    )

    story = []
    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        "TitleCustom",
        parent=styles["Title"],
        fontSize=24,
        textColor=colors.HexColor("#0080C0"),
        alignment=TA_CENTER,
        spaceAfter=12,
    )
    subtitle_style = ParagraphStyle(
        "SubtitleCustom",
        parent=styles["Normal"],
        fontSize=13,
        textColor=colors.HexColor("#A855F7"),
        alignment=TA_CENTER,
        spaceAfter=20,
    )
    h1_style = ParagraphStyle(
        "H1Custom",
        parent=styles["Heading1"],
        fontSize=16,
        textColor=colors.HexColor("#0080C0"),
        spaceAfter=8,
        spaceBefore=16,
    )
    body_style = ParagraphStyle(
        "BodyCustom",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#333333"),
        spaceAfter=8,
    )
    small_style = ParagraphStyle(
        "SmallCustom",
        parent=styles["Normal"],
        fontSize=9,
        textColor=colors.HexColor("#64748B"),
        alignment=TA_CENTER,
    )

    # TITLE
    story.append(Paragraph("SigmaSight", title_style))
    story.append(Paragraph("Detection Coverage Intelligence Report", subtitle_style))
    story.append(Paragraph(f"Generated: {datetime.now().strftime('%B %d, %Y at %I:%M %p')}", small_style))
    story.append(Spacer(1, 0.3 * inch))

    # EXECUTIVE SUMMARY
    story.append(Paragraph("Executive Summary", h1_style))
    tactic_counts = coverage.get("tactic_counts", {})
    technique_counts = coverage.get("technique_counts", {})
    covered = sum(1 for tid in mitre if tid in technique_counts)
    coverage_pct = round((covered / len(mitre) * 100), 1) if mitre else 0

    summary_text = f"""
    This report analyzes <b>{len(rules)} Sigma detection rules</b> against a curated set of 
    <b>{len(mitre)} MITRE ATT&amp;CK techniques</b>. Overall technique coverage is 
    <b>{coverage_pct}%</b> ({covered} of {len(mitre)} techniques covered).
    """
    story.append(Paragraph(summary_text, body_style))

    # KEY METRICS TABLE
    story.append(Paragraph("Key Metrics", h1_style))
    metrics_data = [
        ["Metric", "Value"],
        ["Total Rules Analyzed", str(len(rules))],
        ["Reference Techniques", str(len(mitre))],
        ["Techniques Covered", f"{covered} ({coverage_pct}%)"],
        ["Techniques Uncovered", str(len(mitre) - covered)],
        ["Invalid Technique IDs Found", str(len(coverage.get("invalid_ids", {})))],
        ["Unknown Technique IDs", str(len(coverage.get("unknown_ids", {})))],
    ]
    metrics_table = Table(metrics_data, colWidths=[3 * inch, 2 * inch])
    metrics_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F2937")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 10),
        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DDDDDD")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F5F5F5")]),
        ("FONTSIZE", (0, 1), (-1, -1), 10),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(metrics_table)

    # COVERAGE BY TACTIC
    story.append(Paragraph("Coverage by MITRE ATT&amp;CK Tactic", h1_style))
    tactic_data = [["Tactic", "Rules", "Status"]]
    all_tactics = [
        "Reconnaissance", "Resource Development", "Initial Access", "Execution",
        "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
        "Discovery", "Lateral Movement", "Collection", "Command and Control",
        "Exfiltration", "Impact"
    ]
    for tactic in all_tactics:
        count = tactic_counts.get(tactic, 0)
        if count == 0:
            status = "GAP"
        elif count < 5:
            status = "WEAK"
        elif count < 20:
            status = "ADEQUATE"
        else:
            status = "STRONG"
        tactic_data.append([tactic, str(count), status])

    tactic_table = Table(tactic_data, colWidths=[2.5 * inch, 1 * inch, 1.5 * inch])
    tactic_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F2937")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ALIGN", (1, 0), (1, -1), "CENTER"),
        ("ALIGN", (2, 0), (2, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DDDDDD")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F5F5F5")]),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(tactic_table)

    story.append(PageBreak())

    # UNCOVERED TECHNIQUES
    story.append(Paragraph("Techniques with Zero Coverage", h1_style))
    uncovered = [
        (tid, info["name"], info["tactic"])
        for tid, info in mitre.items()
        if tid not in technique_counts
    ]
    if uncovered:
        uncov_data = [["Technique ID", "Name", "Tactic"]]
        for tid, name, tactic in uncovered[:30]:
            uncov_data.append([tid, name, tactic])
        uncov_table = Table(uncov_data, colWidths=[1.2 * inch, 2.8 * inch, 1.5 * inch])
        uncov_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#C00030")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DDDDDD")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#FFF5F5")]),
            ("PADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(uncov_table)
        if len(uncovered) > 30:
            story.append(Spacer(1, 0.1 * inch))
            story.append(Paragraph(f"<i>Showing first 30 of {len(uncovered)} uncovered techniques.</i>", body_style))
    else:
        story.append(Paragraph("No uncovered techniques.", body_style))

    # INVALID IDS
    invalid_ids = coverage.get("invalid_ids", {})
    if invalid_ids:
        story.append(Spacer(1, 0.2 * inch))
        story.append(Paragraph("Invalid MITRE Technique IDs Detected", h1_style))
        story.append(Paragraph(
            "The following technique IDs appear in your Sigma rules but do not exist in the official MITRE ATT&amp;CK framework:",
            body_style
        ))
        inv_data = [["Invalid ID", "Occurrences"]]
        for tid, count in invalid_ids.items():
            inv_data.append([tid, str(count)])
        inv_table = Table(inv_data, colWidths=[2 * inch, 2 * inch])
        inv_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#C00030")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DDDDDD")),
            ("PADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(inv_table)

    # FOOTER
    story.append(Spacer(1, 0.4 * inch))
    story.append(Paragraph(
        "<i>Report generated by SigmaSight — Detection Coverage Intelligence Platform</i>",
        small_style
    ))

    doc.build(story)
    buffer.seek(0)
    return buffer


def generate_json_export():
    """Generate JSON export of full analysis data."""
    data = load_data()
    export = {
        "generated_at": datetime.now().isoformat(),
        "platform": "SigmaSight",
        "version": "1.0",
        "coverage_report": data["coverage"],
        "rules_analyzed": len(data["rules"]),
        "mitre_reference_size": len(data["mitre"]),
        "rules": data["rules"],
    }
    return json.dumps(export, indent=2)


def generate_csv_export():
    """Generate CSV export of rule → MITRE mapping."""
    data = load_data()
    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "Rule Title", "Severity", "Technique IDs",
        "Technique Names", "Tactics"
    ])

    for rule in data["rules"]:
        techniques = rule.get("mapped_techniques", [])
        tech_ids = "; ".join([t["id"] for t in techniques]) if techniques else ""
        tech_names = "; ".join([t["name"] for t in techniques]) if techniques else ""
        tactics = "; ".join(list(set([t["tactic"] for t in techniques]))) if techniques else ""
        writer.writerow([
            rule.get("title", ""),
            rule.get("level", ""),
            tech_ids,
            tech_names,
            tactics,
        ])

    return output.getvalue()


def generate_executive_summary_text():
    """Generate a plain-text executive summary."""
    data = load_data()
    if not data["coverage"]:
        return "No analysis data available."

    coverage = data["coverage"]
    rules = data["rules"]
    mitre = data["mitre"]
    tactic_counts = coverage.get("tactic_counts", {})
    technique_counts = coverage.get("technique_counts", {})
    covered = sum(1 for tid in mitre if tid in technique_counts)
    coverage_pct = round((covered / len(mitre) * 100), 1) if mitre else 0

    strongest = max([(t, c) for t, c in tactic_counts.items() if t != "Unknown"], key=lambda x: x[1])
    weakest = min([(t, c) for t, c in tactic_counts.items() if t != "Unknown"], key=lambda x: x[1])

    return f"""SIGMASIGHT — EXECUTIVE SUMMARY
Generated: {datetime.now().strftime('%B %d, %Y')}

DETECTION POSTURE OVERVIEW
================================
Total Detection Rules: {len(rules)}
MITRE ATT&CK Coverage: {covered} of {len(mitre)} techniques ({coverage_pct}%)
Strongest Tactic: {strongest[0]} ({strongest[1]} rules)
Weakest Tactic: {weakest[0]} ({weakest[1]} rules)
Invalid Technique IDs: {len(coverage.get('invalid_ids', {}))}

STRATEGIC ASSESSMENT
================================
Your detection library provides {coverage_pct}% coverage across the MITRE ATT&CK 
framework's most relevant techniques. The concentration in {strongest[0]} suggests 
strong defensive capability at that stage of the attack chain, while limited 
coverage in {weakest[0]} represents a strategic blind spot that should be 
prioritized for remediation.

RECOMMENDED NEXT STEPS
================================
1. Review and address the {len(coverage.get('gaps', []))} tactic-level coverage gaps
2. Investigate the {len(coverage.get('invalid_ids', {}))} invalid technique IDs found in rules
3. Prioritize new rule development for {weakest[0]} tactic
4. Consider load balancing rule investment across all 14 tactics

—
Report generated by SigmaSight — Detection Coverage Intelligence Platform
"""