import yaml
import re
import json
import os


# Known invalid technique IDs found in some Sigma rules (typos, deprecated, non-standard)
KNOWN_INVALID_IDS = {
    "T1685",        # Doesn't exist in official MITRE ATT&CK
    "T1685.001",    # Doesn't exist
    "T1685.005",    # Doesn't exist
    "T1686.003",    # Doesn't exist (real one is T1562.004)
}


def parse_sigma_rule_text(yaml_text):
    """Parse Sigma rule from raw YAML text (used by both batch and live analyzer)."""
    if not yaml_text or not yaml_text.strip():
        raise ValueError("Empty rule input")

    rule = yaml.safe_load(yaml_text)
    if not isinstance(rule, dict):
        raise ValueError("Invalid Sigma rule format (must be a YAML object)")

    parsed = {
        "title": rule.get("title"),
        "id": rule.get("id"),
        "description": rule.get("description"),   # ✅ FIX: was missing
        "level": rule.get("level"),
        "status": rule.get("status"),
        "author": rule.get("author"),
        "date": rule.get("date"),
        "references": rule.get("references", []),
        "logsource": rule.get("logsource", {}),
        "detection": rule.get("detection", {}),
        "falsepositives": rule.get("falsepositives", []),
        "tags": rule.get("tags", []),
    }
    return parsed


def parse_sigma_rule(filepath):
    """Parse Sigma rule from a file path (used by the batch coverage report)."""
    with open(filepath, "r", encoding="utf-8") as f:
        return parse_sigma_rule_text(f.read())


def extract_technique_ids(tags):
    """Extract MITRE ATT&CK technique IDs from Sigma tags."""
    technique_ids = []
    if not tags:
        return technique_ids
    for tag in tags:
        match = re.match(r"attack\.(t\d{4}(?:\.\d{3})?)", tag, re.IGNORECASE)
        if match:
            technique_ids.append(match.group(1).upper())
    return technique_ids


def load_mitre_data(filepath="mitre_tactics.json"):
    """Load the MITRE ATT&CK reference dataset."""
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)


def map_techniques(technique_ids, mitre_data):
    """Map technique IDs to their MITRE names and tactics."""
    mapped = []
    for tid in technique_ids:
        if tid in mitre_data:
            mapped.append({
                "id": tid,
                "name": mitre_data[tid]["name"],
                "tactic": mitre_data[tid]["tactic"],
                "priority": mitre_data[tid].get("priority", "normal"),
                "valid": True,
            })
        elif tid in KNOWN_INVALID_IDS:
            mapped.append({
                "id": tid,
                "name": "Invalid Technique ID",
                "tactic": "Unknown",
                "priority": "invalid",
                "valid": False,
            })
        else:
            mapped.append({
                "id": tid,
                "name": "Unknown",
                "tactic": "Unknown",
                "priority": "unmapped",
                "valid": True,
            })
    return mapped


TACTIC_IMPACT = {
    "Credential Access": "attackers could steal passwords, hashes, or tokens to impersonate legitimate users",
    "Defense Evasion": "attackers could operate undetected by disabling or bypassing security controls",
    "Execution": "attackers could run malicious code on the system",
    "Persistence": "attackers could maintain long-term access even after a reboot or password change",
    "Privilege Escalation": "attackers could gain higher-level permissions than they started with",
    "Lateral Movement": "attackers could spread from one compromised system to others on the network",
    "Collection": "attackers could gather sensitive data before exfiltrating it",
    "Command and Control": "attackers could maintain remote communication with compromised systems",
    "Exfiltration": "attackers could extract stolen data out of the network",
    "Impact": "attackers could disrupt, destroy, or manipulate systems and data",
    "Discovery": "attackers could map out the environment to plan further attacks",
    "Initial Access": "attackers could gain an initial foothold into the environment",
    "Reconnaissance": "attackers could gather information to plan a more targeted attack",
    "Resource Development": "attackers could build infrastructure to support future attack stages",
}


def assess_rule_health(parsed_rule):
    """Check a single rule for missing/weak fields. Returns a list of issue strings."""
    issues = []
    if not parsed_rule.get("level"):
        issues.append("Missing 'level' (severity) field")
    if not parsed_rule.get("description"):    # ✅ FIX: now checks description
        issues.append("Missing 'description' — unclear what this rule detects")
    if not parsed_rule.get("falsepositives"):
        issues.append("No 'falsepositives' documented — may cause noisy alerts")
    if not parsed_rule.get("tags"):
        issues.append("No ATT&CK tags — this rule won't appear in coverage mapping")
    detection = parsed_rule.get("detection", {})
    if not detection:
        issues.append("No 'detection' logic found")
    if not parsed_rule.get("logsource"):
        issues.append("Missing 'logsource' — unclear what data this rule applies to")
    return issues


def generate_single_rule_explanation(parsed_rule, mapped_techniques, health_issues):
    """Template-based AI explanation for one analyzed rule."""
    title = parsed_rule.get("title") or "This rule"

    if mapped_techniques:
        primary = mapped_techniques[0]
        tactic = primary["tactic"]
        impact = TACTIC_IMPACT.get(tactic, "attackers could advance their objectives within the environment")
        what_it_detects = f"'{title}' is designed to detect activity related to {primary['name']} ({primary['id']}), under the '{tactic}' ATT&CK tactic."
        why_it_matters = f"This matters because, in a real attack, {impact}. Detecting this behavior early can prevent that stage of an attack from succeeding."
        technique_line = f"Maps to {primary['id']} ({primary['name']}) — tactic: {tactic}."
    else:
        what_it_detects = f"'{title}' does not currently map to any recognized MITRE ATT&CK technique in the reference dataset."
        why_it_matters = "Without a mapped technique, this rule's coverage can't be tracked against the ATT&CK framework, making it harder to reason about what attack behavior it addresses."
        technique_line = "No ATT&CK technique mapping found."

    if health_issues:
        gap_summary = "Identified gaps: " + "; ".join(health_issues) + "."
        investigate = "A SOC analyst should address these gaps — particularly adding missing severity, false-positive notes, or ATT&CK tags — before relying on this rule in production."
    else:
        gap_summary = "No structural weaknesses detected in this rule's metadata."
        investigate = "This rule appears well-documented. A SOC analyst should still periodically validate it against current attacker tooling to confirm it still triggers as expected."

    return {
        "what_it_detects": what_it_detects,
        "why_it_matters": why_it_matters,
        "technique_summary": technique_line,
        "gap_summary": gap_summary,
        "recommended_action": investigate,
    }


def calculate_risk_score(mapped_techniques, health_issues):
    """0-100 risk score: reflects how critical the technique is + how weak the rule is."""
    score = 0
    reasons = []

    if mapped_techniques:
        primary = mapped_techniques[0]
        if primary.get("tactic") in ("Credential Access", "Defense Evasion", "Execution", "Lateral Movement"):
            score += 40
            reasons.append(f"Maps to a high-impact tactic ({primary['tactic']})")
        elif primary.get("tactic") == "Unknown":
            score += 15
            reasons.append("Technique ID not found in reference set — risk context unclear")
        else:
            score += 20
            reasons.append(f"Maps to {primary['tactic']} (moderate-impact tactic)")
    else:
        score += 10
        reasons.append("No ATT&CK technique mapped — risk context is unclear")

    weakness_penalty = min(len(health_issues) * 15, 50)
    if weakness_penalty:
        reasons.append(f"{len(health_issues)} rule weakness(es) increase risk of missed or noisy detection")
    score += weakness_penalty

    score = min(score, 100)

    if score >= 67:
        band = "High"
    elif score >= 34:
        band = "Medium"
    else:
        band = "Low"

    return {"score": score, "band": band, "reasons": reasons}


def calculate_quality_score(parsed_rule):
    """0-100 quality score: starts at 100, deducts for missing/weak fields."""
    score = 100
    deductions = []

    if not parsed_rule.get("level"):
        score -= 20
        deductions.append("-20: missing severity ('level')")
    if not parsed_rule.get("falsepositives"):
        score -= 15
        deductions.append("-15: no documented false positives")
    if not parsed_rule.get("description"):
        score -= 15
        deductions.append("-15: no description")
    if not parsed_rule.get("logsource"):
        score -= 20
        deductions.append("-20: missing logsource")
    if not parsed_rule.get("detection"):
        score -= 20
        deductions.append("-20: missing detection logic")
    if not parsed_rule.get("tags"):
        score -= 10
        deductions.append("-10: no ATT&CK tags")

    score = max(score, 0)
    return {"score": score, "deductions": deductions}


def generate_recommended_action(health_issues, risk_band):
    """Concise, practical next step for the analyst."""
    if not health_issues:
        return "This rule is well-documented. Periodically re-validate it against current attacker tooling."

    priority_fix = health_issues[0]
    action = f"Start by fixing: {priority_fix}."
    if risk_band == "High":
        action += " Given the high risk rating, prioritize this rule for review soon."
    return action