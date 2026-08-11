import os
from dotenv import load_dotenv

# Load .env FIRST before importing anything that uses env vars
load_dotenv()

from flask import Flask, request, render_template, send_from_directory
import sigma_core
import llm_explainer

app = Flask(__name__)

# Load MITRE data once at startup
mitre_data = sigma_core.load_mitre_data()

DEBUG_MODE = os.getenv("FLASK_ENV", "development") == "development"

# Log AI status on startup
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

                # === AI EXPLANATION (with fallback) ===
                explanation = llm_explainer.generate_ai_rule_explanation(
                    parsed,
                    mapped_techniques,
                    health_issues,
                    fallback_fn=sigma_core.generate_single_rule_explanation,
                )

                risk = sigma_core.calculate_risk_score(mapped_techniques, health_issues)
                quality = sigma_core.calculate_quality_score(parsed)
                recommended_action = sigma_core.generate_recommended_action(
                    health_issues, risk["band"]
                )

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
    return """
    <div style="font-family: sans-serif; padding: 40px; background: #0a0e1a; color: #e8edf5; min-height: 100vh;">
        <h2 style="color: #ff3860;">⚠ Dashboard Not Generated Yet</h2>
        <p style="color: #94a3b8; margin-top: 10px;">Run this command first:</p>
        <pre style="background: #141b2d; padding: 15px; border-radius: 8px; margin-top: 15px; color: #00d4ff;">python parser.py</pre>
        <a href="/" style="display: inline-block; margin-top: 20px; color: #00d4ff;">← Back to Analyzer</a>
    </div>
    """, 404


@app.route("/health")
def health():
    return {
        "status": "ok",
        "techniques_loaded": len(mitre_data),
        "ai_available": llm_explainer.is_ai_available(),
    }


if __name__ == "__main__":
    app.run(debug=DEBUG_MODE, host="0.0.0.0", port=5000)