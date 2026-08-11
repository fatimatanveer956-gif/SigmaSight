import os
import json
from collections import Counter, defaultdict
from jinja2 import Environment, FileSystemLoader

import sigma_core
import llm_explainer


# ==== CONFIG ====
RULES_FOLDER = "sigma-master/rules/windows/process_creation"
OUTPUT_PARSED = "parsed_rules.json"
OUTPUT_MAPPED = "mapped_rules.json"
OUTPUT_COVERAGE = "coverage_report.json"
OUTPUT_HTML = "reports/coverage_report.html"
TEMPLATE_FILE = "report_template.html"
TEMPLATE_DIR = "templates"

ALL_TACTICS = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact"
]

GAP_THRESHOLD = 5


def parse_all_rules(folder):
    """Parse every .yml rule in the folder."""
    results = []
    errors = []
    for filename in os.listdir(folder):
        if not filename.endswith(".yml"):
            continue
        filepath = os.path.join(folder, filename)
        try:
            parsed = sigma_core.parse_sigma_rule(filepath)
            technique_ids = sigma_core.extract_technique_ids(parsed.get("tags", []))
            results.append({
                "title": parsed.get("title"),
                "level": parsed.get("level"),
                "technique_ids": technique_ids,
            })
        except Exception as e:
            errors.append({"file": filename, "error": str(e)})
    if errors:
        print(f"⚠  Encountered errors in {len(errors)} file(s):")
        for err in errors[:5]:
            print(f"    - {err['file']}: {err['error']}")
    return results


def enrich_with_mitre(rules, mitre_data):
    """Add mapped_techniques field to each rule."""
    for rule in rules:
        rule["mapped_techniques"] = sigma_core.map_techniques(
            rule["technique_ids"], mitre_data
        )
    return rules


def count_coverage(mapped_rules):
    """Count how many rules touch each tactic."""
    tactic_counts = {tactic: 0 for tactic in ALL_TACTICS}
    tactic_counts["Unknown"] = 0

    for rule in mapped_rules:
        techniques = rule.get("mapped_techniques", [])
        seen_tactics_this_rule = set()
        for tech in techniques:
            tactic = tech["tactic"]
            if tactic not in tactic_counts:
                tactic_counts[tactic] = 0
            if tactic not in seen_tactics_this_rule:
                tactic_counts[tactic] += 1
                seen_tactics_this_rule.add(tactic)
    return tactic_counts


def count_technique_coverage(mapped_rules):
    """Count how many rules cover each specific technique."""
    tech_counts = Counter()
    for rule in mapped_rules:
        seen = set()
        for tech in rule.get("mapped_techniques", []):
            if tech["id"] not in seen and tech.get("valid", True):
                tech_counts[tech["id"]] += 1
                seen.add(tech["id"])
    return dict(tech_counts)


def build_heatmap_data(mitre_data, technique_counts):
    """
    Build heatmap structure: for each tactic, list its techniques
    with coverage count and color code.
    Returns: {tactic: [{id, name, count, color}, ...]}
    """
    heatmap = {tactic: [] for tactic in ALL_TACTICS}

    for tid, info in mitre_data.items():
        tactic = info.get("tactic")
        if tactic not in ALL_TACTICS:
            continue
        count = technique_counts.get(tid, 0)

        # Color logic
        if count == 0:
            color = "red"
        elif count <= 2:
            color = "yellow"
        else:
            color = "green"

        # Priority flag
        is_priority = info.get("priority") == "high"

        heatmap[tactic].append({
            "id": tid,
            "name": info["name"],
            "count": count,
            "color": color,
            "priority": is_priority,
        })

    # Sort each tactic by: uncovered first, then by count
    for tactic in heatmap:
        heatmap[tactic].sort(key=lambda t: (t["count"], -1 if t["priority"] else 0))

    return heatmap


def calculate_heatmap_stats(heatmap):
    """Overall heatmap summary stats."""
    total_techniques = sum(len(techs) for techs in heatmap.values())
    covered = sum(1 for techs in heatmap.values() for t in techs if t["count"] > 0)
    weak = sum(1 for techs in heatmap.values() for t in techs if 0 < t["count"] <= 2)
    uncovered = sum(1 for techs in heatmap.values() for t in techs if t["count"] == 0)
    priority_uncovered = sum(
        1 for techs in heatmap.values() for t in techs
        if t["count"] == 0 and t["priority"]
    )
    return {
        "total": total_techniques,
        "covered": covered,
        "weak": weak,
        "uncovered": uncovered,
        "priority_uncovered": priority_uncovered,
        "coverage_percent": round((covered / total_techniques * 100), 1) if total_techniques else 0,
    }


def find_gaps(tactic_counts, threshold=GAP_THRESHOLD):
    gaps = []
    for tactic in ALL_TACTICS:
        count = tactic_counts.get(tactic, 0)
        if count < threshold:
            gaps.append({"tactic": tactic, "rule_count": count})
    return gaps


def find_unknown_techniques(mapped_rules):
    """Find technique IDs used in rules but not in the reference dataset."""
    unknown_counter = Counter()
    invalid_counter = Counter()
    for rule in mapped_rules:
        for tech in rule.get("mapped_techniques", []):
            if not tech.get("valid", True):
                invalid_counter[tech["id"]] += 1
            elif tech.get("tactic") == "Unknown":
                unknown_counter[tech["id"]] += 1
    return dict(unknown_counter), dict(invalid_counter)


def calculate_priority_score(tech, mitre_data, gap_tactics):
    score = 50
    if mitre_data.get(tech["id"], {}).get("priority") == "high":
        score += 30
    if tech["tactic"] in gap_tactics:
        score += 20
    return score


def generate_explanation(tech, mitre_data):
    tactic = tech["tactic"]
    impact = sigma_core.TACTIC_IMPACT.get(
        tactic, "attackers could advance their objectives within the environment"
    )
    is_priority = mitre_data.get(tech["id"], {}).get("priority") == "high"

    priority_note = (
        " This technique is also flagged as high real-world prevalence, meaning it is "
        "commonly observed in actual attacks."
        if is_priority else ""
    )

    return {
        "what_it_is": f"{tech['id']} ({tech['name']}) is a technique under the '{tactic}' tactic in the MITRE ATT&CK framework.",
        "why_it_matters": f"With no detection rules covering this technique, {impact}, without triggering any alert.{priority_note}",
        "detection_weakness": f"Your current Sigma rule set has zero coverage for this specific technique, creating a blind spot in the '{tactic}' tactic.",
        "recommended_action": f"Consider researching and writing a Sigma detection rule for {tech['name']} ({tech['id']}), or reviewing SigmaHQ's rule repository for existing community rules covering this technique."
    }


def generate_html_report(context):
    env = Environment(loader=FileSystemLoader(TEMPLATE_DIR))
    template = env.get_template(TEMPLATE_FILE)
    html_output = template.render(**context)

    os.makedirs(os.path.dirname(OUTPUT_HTML), exist_ok=True)
    with open(OUTPUT_HTML, "w", encoding="utf-8") as f:
        f.write(html_output)

    print(f"✅ HTML report saved to {OUTPUT_HTML}")


def main():
    print("🔍 SigmaSight — Batch Coverage Analysis")
    print("=" * 55)

    mitre_data = sigma_core.load_mitre_data()
    print(f"📚 Loaded {len(mitre_data)} techniques from reference dataset")

    print(f"📂 Scanning: {RULES_FOLDER}")
    all_rules = parse_all_rules(RULES_FOLDER)
    print(f"✅ Parsed {len(all_rules)} rules")

    with open(OUTPUT_PARSED, "w", encoding="utf-8") as f:
        json.dump(all_rules, f, indent=2)

    all_rules = enrich_with_mitre(all_rules, mitre_data)
    with open(OUTPUT_MAPPED, "w", encoding="utf-8") as f:
        json.dump(all_rules, f, indent=2)

    # --- Coverage stats ---
    tactic_counts = count_coverage(all_rules)
    gaps = find_gaps(tactic_counts)
    unknown_ids, invalid_ids = find_unknown_techniques(all_rules)

    # --- NEW: Heatmap data ---
    technique_counts = count_technique_coverage(all_rules)
    heatmap = build_heatmap_data(mitre_data, technique_counts)
    heatmap_stats = calculate_heatmap_stats(heatmap)

    with open(OUTPUT_COVERAGE, "w", encoding="utf-8") as f:
        json.dump({
            "tactic_counts": tactic_counts,
            "gaps": gaps,
            "unknown_ids": unknown_ids,
            "invalid_ids": invalid_ids,
            "technique_counts": technique_counts,
            "heatmap_stats": heatmap_stats,
        }, f, indent=2)

    print("\n📊 Coverage by tactic:")
    for tactic, count in tactic_counts.items():
        marker = "🔴" if count < GAP_THRESHOLD and tactic in ALL_TACTICS else "🟢"
        print(f"  {marker} {tactic}: {count} rules")

    print(f"\n🗺  Heatmap: {heatmap_stats['covered']}/{heatmap_stats['total']} techniques covered ({heatmap_stats['coverage_percent']}%)")
    print(f"   🟢 Green (3+ rules): {heatmap_stats['covered'] - heatmap_stats['weak']}")
    print(f"   🟡 Yellow (1-2 rules): {heatmap_stats['weak']}")
    print(f"   🔴 Red (0 rules): {heatmap_stats['uncovered']}")
    print(f"   🔥 Priority uncovered: {heatmap_stats['priority_uncovered']}")

    if unknown_ids:
        print(f"\n⚠  Found {len(unknown_ids)} unknown technique IDs")
    if invalid_ids:
        print(f"🚨 Found {len(invalid_ids)} invalid technique IDs: {list(invalid_ids.keys())}")

    all_technique_ids_used = {
        tid for rule in all_rules for tid in rule["technique_ids"] if tid in mitre_data
    }
    total_reference_techniques = len(mitre_data)
    techniques_mapped_count = len(all_technique_ids_used)
    overall_coverage_percentage = round(
        (techniques_mapped_count / total_reference_techniques) * 100, 1
    ) if total_reference_techniques else 0

    uncovered_techniques = [
        {"id": tid, "name": info["name"], "tactic": info["tactic"]}
        for tid, info in mitre_data.items()
        if tid not in all_technique_ids_used
    ]

    critical_uncovered = [
        tech for tech in uncovered_techniques
        if mitre_data.get(tech["id"], {}).get("priority") == "high"
    ]

    tactic_counts_display = {t: tactic_counts.get(t, 0) for t in ALL_TACTICS}
    unmapped_rules_count = tactic_counts.get("Unknown", 0)
    max_tactic_count = max(tactic_counts_display.values()) if tactic_counts_display else 1

    gap_tactics = {g["tactic"] for g in gaps}
    for tech in uncovered_techniques:
        tech["priority_score"] = calculate_priority_score(tech, mitre_data, gap_tactics)

    top_priority_gaps = sorted(
        uncovered_techniques, key=lambda t: t["priority_score"], reverse=True
    )[:10]

    # Use AI for top priority gap explanations (with template fallback)
    if llm_explainer.is_ai_available():
        print("🤖 Generating AI explanations for top priority gaps...")
    for tech in top_priority_gaps:
        tech["explanation"] = llm_explainer.generate_ai_gap_explanation(
            tech, mitre_data, fallback_fn=generate_explanation
        )

    total_tactics_covered = sum(1 for count in tactic_counts_display.values() if count >= GAP_THRESHOLD)

    generate_html_report({
        "total_rules": len(all_rules),
        "total_tactics_covered": total_tactics_covered,
        "total_gaps": len(gaps),
        "tactic_counts": tactic_counts_display,
        "max_tactic_count": max_tactic_count,
        "unmapped_rules_count": unmapped_rules_count,
        "techniques_mapped_count": techniques_mapped_count,
        "total_reference_techniques": total_reference_techniques,
        "overall_coverage_percentage": overall_coverage_percentage,
        "uncovered_techniques": uncovered_techniques,
        "critical_uncovered": critical_uncovered,
        "top_priority_gaps": top_priority_gaps,
        "gaps": gaps,
        "rules": all_rules,
        "unknown_ids": unknown_ids,
        "invalid_ids": invalid_ids,
        # NEW: Heatmap data
        "heatmap": heatmap,
        "heatmap_stats": heatmap_stats,
        "all_tactics": ALL_TACTICS,
    })

    print("=" * 55)
    if llm_explainer.is_ai_available():
        print("🤖 Groq LLM: ONLINE — AI-powered explanations enabled")
    else:
        print("🤖 Groq LLM: OFFLINE — using template fallback")
    print("✅ Batch analysis complete.")


if __name__ == "__main__":
    main()