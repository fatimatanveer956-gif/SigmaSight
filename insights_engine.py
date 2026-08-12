"""
SigmaSight Insights Engine
Generates strategic AI-powered insights about the entire rule library.
Uses caching to minimize API calls.
"""
import os
import json
from functools import lru_cache
from datetime import datetime

import llm_explainer


def load_analysis_data():
    """Load all analysis data files."""
    data = {}
    try:
        with open("coverage_report.json", "r", encoding="utf-8") as f:
            data["coverage"] = json.load(f)
    except FileNotFoundError:
        data["coverage"] = None

    try:
        with open("mapped_rules.json", "r", encoding="utf-8") as f:
            data["rules"] = json.load(f)
    except FileNotFoundError:
        data["rules"] = []

    try:
        with open("mitre_tactics.json", "r", encoding="utf-8") as f:
            data["mitre"] = json.load(f)
    except FileNotFoundError:
        data["mitre"] = {}

    return data


def compute_stats(data):
    """Compute key statistics for AI to analyze."""
    if not data["coverage"] or not data["rules"]:
        return None

    coverage = data["coverage"]
    rules = data["rules"]
    mitre = data["mitre"]

    tactic_counts = coverage.get("tactic_counts", {})
    total_rules = len(rules)
    total_techniques_ref = len(mitre)

    strongest_tactics = sorted(
        [(t, c) for t, c in tactic_counts.items() if t != "Unknown"],
        key=lambda x: x[1],
        reverse=True
    )[:3]

    weakest_tactics = sorted(
        [(t, c) for t, c in tactic_counts.items() if t != "Unknown"],
        key=lambda x: x[1]
    )[:3]

    technique_counts = coverage.get("technique_counts", {})
    priority_uncovered = [
        {"id": tid, "name": info["name"], "tactic": info["tactic"]}
        for tid, info in mitre.items()
        if info.get("priority") == "high" and tid not in technique_counts
    ]

    covered_count = sum(1 for tid in mitre if tid in technique_counts)
    coverage_percent = round((covered_count / total_techniques_ref * 100), 1) if total_techniques_ref else 0

    max_tactic_count = max(tactic_counts.values()) if tactic_counts else 1
    non_zero_counts = [c for t, c in tactic_counts.items() if t != "Unknown" and c > 0]
    min_tactic_count = min(non_zero_counts) if non_zero_counts else 1
    concentration_ratio = round(max_tactic_count / min_tactic_count, 1) if min_tactic_count else 0

    return {
        "total_rules": total_rules,
        "total_techniques_ref": total_techniques_ref,
        "covered_count": covered_count,
        "coverage_percent": coverage_percent,
        "strongest_tactics": strongest_tactics,
        "weakest_tactics": weakest_tactics,
        "priority_uncovered": priority_uncovered,
        "max_tactic_count": max_tactic_count,
        "min_tactic_count": min_tactic_count,
        "concentration_ratio": concentration_ratio,
        "tactic_counts": tactic_counts,
    }


@lru_cache(maxsize=1)
def _cached_executive_summary(stats_json):
    """Generate executive summary with AI (cached)."""
    stats = json.loads(stats_json)

    if not llm_explainer.is_ai_available():
        return _template_executive_summary(stats)

    prompt = (
        "You are a senior detection engineering consultant analyzing a SOC's Sigma rule library.\n\n"
        "Statistics:\n"
        f"- Total detection rules: {stats['total_rules']}\n"
        f"- MITRE ATT&CK techniques covered: {stats['covered_count']} of {stats['total_techniques_ref']} ({stats['coverage_percent']}%)\n"
        f"- Strongest tactic: {stats['strongest_tactics'][0][0]} with {stats['strongest_tactics'][0][1]} rules\n"
        f"- Weakest tactic: {stats['weakest_tactics'][0][0]} with {stats['weakest_tactics'][0][1]} rules\n"
        f"- Coverage concentration ratio: {stats['concentration_ratio']}x (max vs min tactic)\n"
        f"- High-priority blind spots: {len(stats['priority_uncovered'])} techniques\n\n"
        "Write a 2-paragraph executive summary (150-200 words total) for the SOC manager. "
        "First paragraph: Overall detection posture assessment. "
        "Second paragraph: Most critical strategic recommendation. "
        "Use professional but accessible language. No markdown formatting. No bullet points. "
        "Just prose paragraphs separated by a blank line."
    )

    result = llm_explainer._call_groq(prompt, max_tokens=400, temperature=0.4)
    if not result:
        return _template_executive_summary(stats)
    return result


def _template_executive_summary(stats):
    """Fallback executive summary."""
    strongest = stats['strongest_tactics'][0]
    weakest = stats['weakest_tactics'][0]
    para1 = (
        f"Your detection rule library contains {stats['total_rules']} Sigma rules covering "
        f"{stats['covered_count']} of {stats['total_techniques_ref']} MITRE ATT&CK techniques "
        f"({stats['coverage_percent']}% coverage). The strongest area of your detection posture is "
        f"{strongest[0]} with {strongest[1]} supporting rules, while {weakest[0]} represents your most "
        f"significant gap with only {weakest[1]} rules. The concentration ratio between your best and "
        f"worst covered tactics is {stats['concentration_ratio']}x, indicating a potentially imbalanced "
        f"detection strategy."
    )
    para2 = (
        f"The most critical strategic recommendation is to address the {len(stats['priority_uncovered'])} "
        f"high-priority uncovered techniques, as these represent commonly observed attacker behaviors "
        f"with zero detection coverage. Prioritizing rule development for these blind spots, particularly "
        f"in the {weakest[0]} tactic, would meaningfully improve your organization's threat detection maturity."
    )
    return para1 + "\n\n" + para2


@lru_cache(maxsize=1)
def _cached_strengths(stats_json):
    """AI-generated top 3 strengths."""
    stats = json.loads(stats_json)
    if not llm_explainer.is_ai_available():
        return _template_strengths(stats)

    top3 = stats['strongest_tactics'][:3]
    strengths_text = "\n".join([f"- {t[0]}: {t[1]} rules" for t in top3])

    prompt = (
        "Analyze these top 3 strongest tactics in a SOC's detection coverage:\n\n"
        f"{strengths_text}\n\n"
        "For each tactic, write exactly 2 sentences explaining:\n"
        "1. What type of attacker behavior this coverage helps detect\n"
        "2. Why having strong coverage here is strategically valuable\n\n"
        "Format your response as exactly 3 sections separated by |||\n"
        "Section format: TACTIC_NAME: explanation_text\n\n"
        "Just the 3 sections with ||| between them. No extra text."
    )

    result = llm_explainer._call_groq(prompt, max_tokens=500, temperature=0.4)
    if not result:
        return _template_strengths(stats)

    parts = result.split("|||")
    if len(parts) < 3:
        return _template_strengths(stats)

    return [
        {"tactic": top3[i][0], "count": top3[i][1], "insight": parts[i].strip()}
        for i in range(min(3, len(parts)))
    ]


def _template_strengths(stats):
    """Fallback strengths."""
    top3 = stats['strongest_tactics'][:3]
    return [
        {
            "tactic": t[0],
            "count": t[1],
            "insight": (
                f"{t[0]}: Strong detection coverage with {t[1]} rules addressing this tactic. "
                f"This provides robust visibility into attacker behavior at this stage of the attack chain, "
                f"enabling early identification and response."
            )
        }
        for t in top3
    ]


@lru_cache(maxsize=1)
def _cached_blindspots(stats_json):
    """AI-generated top 3 blind spots."""
    stats = json.loads(stats_json)
    if not llm_explainer.is_ai_available():
        return _template_blindspots(stats)

    bottom3 = stats['weakest_tactics'][:3]
    priority_gaps = stats['priority_uncovered'][:3]

    weakness_text = "\n".join([f"- {t[0]}: only {t[1]} rules" for t in bottom3])
    if priority_gaps:
        priority_text = "\n".join([f"- {t['id']} ({t['name']}) - {t['tactic']}" for t in priority_gaps])
    else:
        priority_text = "None"

    prompt = (
        "Analyze these detection blind spots in a SOC's coverage:\n\n"
        f"WEAKEST TACTICS:\n{weakness_text}\n\n"
        f"HIGH-PRIORITY UNCOVERED TECHNIQUES:\n{priority_text}\n\n"
        "For the 3 weakest tactics, write exactly 2 sentences each explaining:\n"
        "1. What attacker capabilities go undetected due to this gap\n"
        "2. What specific real-world attack scenarios this exposes the SOC to\n\n"
        "Format as 3 sections separated by |||\n"
        "TACTIC_NAME: explanation_text\n\n"
        "Just the 3 sections. No extra text."
    )

    result = llm_explainer._call_groq(prompt, max_tokens=500, temperature=0.4)
    if not result:
        return _template_blindspots(stats)

    parts = result.split("|||")
    if len(parts) < 3:
        return _template_blindspots(stats)

    return [
        {"tactic": bottom3[i][0], "count": bottom3[i][1], "insight": parts[i].strip()}
        for i in range(min(3, len(parts)))
    ]


def _template_blindspots(stats):
    """Fallback blind spots."""
    bottom3 = stats['weakest_tactics'][:3]
    return [
        {
            "tactic": t[0],
            "count": t[1],
            "insight": (
                f"{t[0]}: This tactic has only {t[1]} detection rules, representing a significant blind spot. "
                f"Attackers operating in this phase of an attack chain could evade detection, potentially "
                f"allowing them to advance their objectives without triggering any alerts."
            )
        }
        for t in bottom3
    ]


@lru_cache(maxsize=1)
def _cached_suggested_rules(stats_json):
    """AI-generated 5 suggested rules to write next."""
    stats = json.loads(stats_json)
    if not llm_explainer.is_ai_available():
        return _template_suggested_rules(stats)

    priority_gaps = stats['priority_uncovered'][:5]
    if not priority_gaps:
        return _template_suggested_rules(stats)

    gaps_text = "\n".join([f"- {t['id']} ({t['name']}) in {t['tactic']}" for t in priority_gaps])

    prompt = (
        "A SOC needs to write new Sigma detection rules to close these blind spots:\n\n"
        f"{gaps_text}\n\n"
        "For each technique, suggest a specific Sigma rule to write. "
        "Write exactly 5 suggestions separated by |||\n\n"
        "Each suggestion format:\n"
        "TECHNIQUE_ID: Rule Title | Brief description | Detection approach\n\n"
        "Just 5 suggestions separated by |||. No extra text."
    )

    result = llm_explainer._call_groq(prompt, max_tokens=800, temperature=0.5)
    if not result:
        return _template_suggested_rules(stats)

    parts = result.split("|||")
    suggestions = []
    for i, part in enumerate(parts[:5]):
        part = part.strip()
        if ":" in part and "|" in part:
            try:
                tech_part, rest = part.split(":", 1)
                title_part, desc_part, approach_part = rest.split("|", 2)
                suggestions.append({
                    "technique_id": tech_part.strip(),
                    "title": title_part.strip(),
                    "description": desc_part.strip(),
                    "approach": approach_part.strip(),
                })
            except ValueError:
                continue

    if len(suggestions) < 3:
        return _template_suggested_rules(stats)

    return suggestions


def _template_suggested_rules(stats):
    """Fallback rule suggestions."""
    priority_gaps = stats['priority_uncovered'][:5]
    if not priority_gaps:
        priority_gaps = [{"id": "T0000", "name": "Custom Technique", "tactic": stats['weakest_tactics'][0][0]}] * 3

    return [
        {
            "technique_id": t['id'],
            "title": f"Detect {t['name']} Activity",
            "description": f"Detects behavior associated with {t['name']} technique in the {t['tactic']} tactic.",
            "approach": "Monitor relevant log sources for indicators matching this technique's typical implementation patterns."
        }
        for t in priority_gaps[:5]
    ]


def generate_full_insights():
    """Generate all AI insights. Main entry point."""
    data = load_analysis_data()
    stats = compute_stats(data)

    if not stats:
        return {
            "available": False,
            "error": "Coverage data not available. Run 'python parser.py' first to generate the analysis.",
        }

    stats_json = json.dumps({
        "total_rules": stats['total_rules'],
        "total_techniques_ref": stats['total_techniques_ref'],
        "covered_count": stats['covered_count'],
        "coverage_percent": stats['coverage_percent'],
        "strongest_tactics": stats['strongest_tactics'],
        "weakest_tactics": stats['weakest_tactics'],
        "priority_uncovered": stats['priority_uncovered'][:10],
        "concentration_ratio": stats['concentration_ratio'],
    }, sort_keys=True)

    return {
        "available": True,
        "ai_powered": llm_explainer.is_ai_available(),
        "stats": stats,
        "executive_summary": _cached_executive_summary(stats_json),
        "strengths": _cached_strengths(stats_json),
        "blindspots": _cached_blindspots(stats_json),
        "suggested_rules": _cached_suggested_rules(stats_json),
        "generated_at": datetime.now().strftime("%B %d, %Y at %I:%M %p"),
    }