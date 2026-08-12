⚠️ IMPORTANT — Before pasting, replace these placeholders:

YOUR_USERNAME → your GitHub username
YOUR_LIVE_URL → your PythonAnywhere URL WITHOUT https:// (e.g., fatimatanveer.pythonanywhere.com)
YOUR_LINKEDIN_URL → your LinkedIn profile URL (or delete that line if none)
Update the year if not 2026
Markdown

<div align="center">

# 🛡️ SigmaSight

### Detection Coverage Intelligence Platform

**AI-powered analysis of Sigma detection rules against the MITRE ATT&CK framework**

[![Live Demo](https://img.shields.io/badge/🌐_Live_Demo-Try_Now-00d4ff?style=for-the-badge)](https://YOUR_LIVE_URL)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.0-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Groq](https://img.shields.io/badge/AI-Groq_Llama_3.3-a855f7?style=for-the-badge)](https://groq.com/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT&CK-ff3860?style=for-the-badge)](https://attack.mitre.org/)
[![License](https://img.shields.io/badge/License-MIT-00ff88?style=for-the-badge)](LICENSE)

*Turn your Sigma rule library into actionable detection intelligence.*

</div>

---

## 🎯 The Problem

SOC teams accumulate hundreds of detection rules over time, but lack visibility into two critical questions:

1. **"What are we actually detecting, and where are our blind spots?"**
2. **"Is this individual rule reliable, or is it weak and noisy?"**

Without automated tooling, answering these requires manually cross-referencing thousands of rules against the MITRE ATT&CK framework — slow, error-prone, and rarely done comprehensively.

## 💡 The Solution

**SigmaSight** analyzes Sigma detection rules from two complementary angles:

- 📊 **Organization-wide Coverage Dashboard** — batch analyze 1,000+ rules against MITRE ATT&CK, surface gaps, priority scores, and visualize coverage with an interactive heatmap
- 🔬 **Live Rule Analyzer** — paste any Sigma rule, get instant AI-powered risk scoring, quality scoring, and improvement recommendations

---

## ✨ Key Features

### 🗺️ MITRE ATT&CK Coverage Heatmap
Visual matrix of all 14 tactics with color-coded technique cells showing your coverage at a glance.
- 🟢 **Green** — Well covered (3+ rules)
- 🟡 **Yellow** — Weak coverage (1-2 rules)
- 🔴 **Red** — Zero coverage (blind spot)
- 🔥 **Priority indicator** for high real-world prevalence techniques

### 🤖 Real AI Explanations (Powered by Groq + Llama 3.3 70B)
Not templated text — genuinely intelligent analysis of every rule, with automatic fallback to structured explanations if the API is unavailable.

### 📊 Transparent Scoring System
- **Detection Risk Score (0-100)** — tactic criticality + structural weaknesses
- **Detection Quality Score (0-100)** — completeness of rule metadata
- **Detection Priority Score** — ranks coverage gaps by urgency
- Every score is explainable — no black-box logic

### 🔍 Auto-Discovering Reference Set
SigmaSight scans your rules and identifies:
- ✅ Missing MITRE techniques (auto-adds them with `expand_reference.py`)
- 🚨 Invalid technique IDs (typos, deprecated IDs)
- 📈 Coverage gaps by tactic + technique

### 🎨 Modern SOC-Themed UI
Dark professional interface with animated score rings, color-coded severity badges, MITRE mapping cards, and responsive layouts.

---

## 🖼️ Screenshots

### 🔬 Live Rule Analyzer
> Paste any Sigma rule → instant AI-powered analysis

![Analyzer Screenshot](docs/screenshot-analyzer.png)

### 🗺️ MITRE ATT&CK Coverage Heatmap
> Visual matrix of all 14 tactics × techniques with color-coded coverage

![Heatmap Screenshot](docs/screenshot-heatmap.png)

### 📊 Coverage Intelligence Dashboard
> Batch analysis of your entire rule library

![Dashboard Screenshot](docs/screenshot-dashboard.png)

---

## 🏗️ Architecture
┌────────────────────────────────────┐
│ sigma_core.py │
│ (shared analysis engine) │
└────────────────┬───────────────────┘
│
┌───────┴────────┐
│ │
┌─────▼─────┐ ┌─────▼─────┐
│ parser.py │ │ app.py │
│ (batch) │ │ (Flask) │
└─────┬─────┘ └─────┬─────┘
│ │
│ └──► llm_explainer.py
│ (Groq LLM + fallback)
│
▼
Coverage Dashboard (HTML)

text


**Shared engine principle:** Both the batch script and Flask app call the same parsing, mapping, and scoring functions — ensuring consistent results across the platform.

---

## 📊 Real-World Results

Tested against **1,183 real Sigma rules** from SigmaHQ (Windows process_creation category):

| Metric | Result |
|---|---|
| Rules parsed | 1,183 |
| Techniques mapped | 232 / 233 (99.6%) |
| Reference dataset size | 233 curated MITRE techniques |
| Auto-discovered missing techniques | 98 → resolved to 0 |
| Invalid MITRE IDs flagged | 2 (T1685.001, T1685.005) |
| Coverage per tactic | Ranges from 4 (Reconnaissance) to 482 (Defense Evasion) |

---

## 🚀 Quick Start (Local Development)

### 1. Clone the repository
```bash
git clone https://github.com/YOUR_USERNAME/SigmaSight.git
cd SigmaSight
2. Install dependencies
Bash

pip install -r requirements.txt
3. Configure environment
Create .env file:

env

GROQ_API_KEY=gsk_your_groq_key_here
FLASK_ENV=development
AI_ENABLED=true
Get a free Groq API key at console.groq.com.

4. (Optional) Download Sigma rules for batch analysis
Bash

git clone https://github.com/SigmaHQ/sigma.git sigma-master
python parser.py
5. Run the live analyzer
Bash

python app.py
Open http://127.0.0.1:5000 in your browser.

🧠 Scoring Methodology
Detection Risk Score (0-100)
Reflects operational risk from tactic criticality + rule weaknesses.

text

+40  Maps to high-impact tactic (Credential Access, Defense Evasion,
     Execution, Lateral Movement)
+20  Maps to any other tactic
+10  No tactic mapped
+15  Per structural weakness (max +50)

Bands: 0-33 = Low, 34-66 = Medium, 67+ = High
Detection Quality Score (0-100)
Rewards well-documented, complete rules.

text

Starts at 100, deducts:
-20  Missing severity (level)
-20  Missing logsource
-20  Missing detection logic
-15  Missing description
-15  No documented false positives
-10  No ATT&CK tags
Detection Priority Score (Coverage Gaps)
Ranks uncovered techniques by urgency.

text

+50  Base (technique has zero coverage)
+30  High real-world prevalence flag
+20  Technique's tactic is weak overall
All scoring formulas are transparent and explainable — a deliberate design choice to avoid black-box scoring.

🛠️ Tech Stack
Layer	Technology
Backend	Python 3.10+, Flask 3.0
Frontend	Jinja2 templates, HTML5/CSS3, Font Awesome
AI	Groq API + Llama 3.3 70B
Data	Sigma YAML rules, curated MITRE ATT&CK reference
Deployment	PythonAnywhere (WSGI)
Parsing	PyYAML
📁 Project Structure
text

SigmaSight/
├── app.py                    # Flask live analyzer
├── parser.py                 # Batch coverage analyzer
├── sigma_core.py             # Shared analysis engine
├── llm_explainer.py          # Groq AI integration + fallback
├── expand_reference.py       # Auto-heal MITRE reference set
├── mitre_tactics.json        # Curated MITRE technique database (233 techniques)
├── requirements.txt
├── templates/
│   ├── analyzer.html         # Live analyzer UI
│   └── report_template.html  # Batch dashboard UI (with heatmap)
├── reports/
│   └── coverage_report.html  # Generated dashboard
└── docs/                     # Screenshots
🎯 Design Decisions
Decision	Reasoning
Curated ~233-technique reference set	Focused on real-world Windows-relevant techniques with achievable scope
Template fallback for AI	Ensures the app works reliably even if Groq API is unavailable
Transparent formula scoring	No black-box — every score is explainable and defensible
Shared analysis engine	Both batch and live tools produce identical results
Static HTML for batch, Flask for live	Right tool per use case — no over-engineering
🚧 Known Limitations
Reference dataset is a curated subset (~233 of 600+ official MITRE techniques). Coverage percentages are relative to this subset.
Detection logic validation (matching rules against sample logs) is scoped as future work — Sigma's condition grammar is complex enough that the community maintains a dedicated library (pySigma) for this.
Rule scoring weights are hand-tuned rather than derived from a benchmark dataset.
🔮 Roadmap
 Integrate pySigma for actual detection logic validation against sample events
 Support Linux and macOS rule categories (currently Windows-focused)
 Rule comparison mode (side-by-side quality analysis)
 Historical coverage tracking with database persistence
 Auto-suggest MITRE tags for untagged rules using AI
🙏 Acknowledgments
SigmaHQ — the open-source Sigma detection rules community
MITRE ATT&CK — the framework this entire project is built around
Groq — blazing-fast LLM inference for real-time AI explanations
📜 License
MIT License — see LICENSE for details.

👩‍💻 Author
Fatima Tanveer
Detection Engineering / Cybersecurity

🔗 LinkedIn
🐙 GitHub
🌐 Live Demo
<div align="center">
⭐ If SigmaSight helped you understand your detection coverage, consider giving it a star!

Built with 🛡️ for the SOC community

</div> ```