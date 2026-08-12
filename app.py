import os
from dotenv import load_dotenv

load_dotenv()

from flask import Flask, request, render_template, send_from_directory, Response, send_file
import sigma_core
import llm_explainer
import insights_engine
import reports_engine

app = Flask(__name__)

mitre_data = sigma_core.load_mitre_data()
DEBUG_MODE = os.getenv("FLASK_ENV", "development") == "development"

if llm_explainer.is_ai_available():
    print("🤖 Groq LLM: ONLINE ✓")
else:
    print("🤖 Groq LLM: OFFLINE (using template fallback)")


@app.route("/", methods=["GET", "POST"])
def analyze():
    result = None
    error = None
    yaml_input = None

    if request.method == "POST":
        yaml_input = request.form.get("yaml_input", "").strip()
        if not yaml_input:
            error = "Please paste a Sigma rule to analyze."
        else:
            try:
                parsed = sigma_core.parse_sigma_rule_text(yaml_input)
                technique_ids = sigma_core.extract_technique_ids(parsed.get("tags", []))
                mapped_techniques = sigma_core.map_techniques(technique_ids, mitre_data)
                health_issues = sigma_core.assess_rule_health(parsed)
                explanation = llm_explainer.generate_ai_rule_explanation(
                    parsed, mapped_techniques, health_issues,
                    fallback_fn=sigma_core.generate_single_rule_explanation,
                )
                risk = sigma_core.calculate_risk_score(mapped_techniques, health_issues)
                quality = sigma_core.calculate_quality_score(parsed)
                recommended_action = sigma_core.generate_recommended_action(health_issues, risk["band"])
                invalid_techs = [t for t in mapped_techniques if not t.get("valid", True)]

                result = {
                    "title": parsed.get("title") or "Untitled Rule",
                    "description": parsed.get("description"),
                    "level": parsed.get("level"),
                    "author": parsed.get("author"),
                    "status": parsed.get("status"),
                    "logsource": parsed.get("logsource", {}),
                    "mapped_techniques": mapped_techniques,
                    "invalid_techs": invalid_techs,
                    "health_issues": health_issues,
                    "explanation": explanation,
                    "risk": risk,
                    "quality": quality,
                    "recommended_action": recommended_action,
                    "total_reference_techniques": len(mitre_data),
                    "ai_powered": explanation.get("ai_powered", False),
                }
            except Exception as e:
                error = f"Could not parse this rule: {str(e)}"

    return render_template(
        "analyzer.html",
        result=result,
        error=error,
        yaml_input=yaml_input,
        total_techniques=len(mitre_data),
        ai_online=llm_explainer.is_ai_available(),
    )


@app.route("/dashboard")
def dashboard():
    dashboard_path = os.path.join("reports", "coverage_report.html")
    if os.path.exists(dashboard_path):
        return send_from_directory("reports", "coverage_report.html")
    return _dashboard_not_ready()


@app.route("/insights")
def insights():
    """AI-powered strategic insights page."""
    insights_data = insights_engine.generate_full_insights()
    return render_template(
        "insights.html",
        insights=insights_data,
        total_techniques=len(mitre_data),
        ai_online=llm_explainer.is_ai_available(),
    )


@app.route("/reports")
def reports():
    """Reports and exports page."""
    stats = reports_engine.get_report_stats()
    return render_template(
        "reports.html",
        stats=stats,
        available=reports_engine.data_available(),
        total_techniques=len(mitre_data),
        ai_online=llm_explainer.is_ai_available(),
    )


@app.route("/export/pdf")
def export_pdf():
    """Download PDF coverage report."""
    buffer = reports_engine.generate_pdf_report()
    if not buffer:
        return "Analysis data not available. Run parser.py first.", 404
    return send_file(
        buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"SigmaSight_Coverage_Report.pdf",
    )


@app.route("/export/json")
def export_json():
    """Download JSON export."""
    json_data = reports_engine.generate_json_export()
    return Response(
        json_data,
        mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=SigmaSight_Analysis.json"},
    )


@app.route("/export/csv")
def export_csv():
    """Download CSV export."""
    csv_data = reports_engine.generate_csv_export()
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=SigmaSight_Rules.csv"},
    )


@app.route("/export/summary")
def export_summary():
    """Download plain-text executive summary."""
    text = reports_engine.generate_executive_summary_text()
    return Response(
        text,
        mimetype="text/plain",
        headers={"Content-Disposition": "attachment; filename=SigmaSight_Executive_Summary.txt"},
    )


@app.route("/health")
def health():
    return {
        "status": "ok",
        "techniques_loaded": len(mitre_data),
        "ai_available": llm_explainer.is_ai_available(),
    }


def _dashboard_not_ready():
    return """
    <div style="font-family: sans-serif; padding: 40px; background: #0a0e1a; color: #e8edf5; min-height: 100vh;">
        <h2 style="color: #ff3860;">⚠ Dashboard Not Generated Yet</h2>
        <p style="color: #94a3b8; margin-top: 10px;">Run this command first:</p>
        <pre style="background: #141b2d; padding: 15px; border-radius: 8px; margin-top: 15px; color: #00d4ff;">python parser.py</pre>
        <a href="/" style="display: inline-block; margin-top: 20px; color: #00d4ff;">← Back to Analyzer</a>
    </div>
    """, 404


if __name__ == "__main__":
    app.run(debug=DEBUG_MODE, host="0.0.0.0", port=5000)