"""
SigmaSight LLM Explainer
Uses Groq's fast LLM API for real AI explanations.
Falls back to template-based explanations if API fails or is disabled.
"""
import os
from functools import lru_cache
from dotenv import load_dotenv

# Load .env FIRST — before reading any env vars
load_dotenv()

try:
    from groq import Groq
    GROQ_AVAILABLE = True
except ImportError:
    GROQ_AVAILABLE = False

# Configuration
AI_ENABLED = os.getenv("AI_ENABLED", "true").lower() == "true"
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
MODEL_NAME = "llama-3.3-70b-versatile"

# Initialize client
_client = None
if GROQ_AVAILABLE and GROQ_API_KEY and AI_ENABLED:
    try:
        _client = Groq(api_key=GROQ_API_KEY)
        print(f"✓ Groq client initialized (model: {MODEL_NAME})")
    except Exception as e:
        print(f"⚠  Groq client init failed: {e}")
        _client = None
else:
    if not GROQ_AVAILABLE:
        print("⚠  Groq package not installed")
    elif not GROQ_API_KEY:
        print("⚠  GROQ_API_KEY not found in environment")
    elif not AI_ENABLED:
        print("⚠  AI_ENABLED is set to false")


def is_ai_available():
    """Check if AI features are ready to use."""
    return _client is not None


def _call_groq(prompt, max_tokens=500, temperature=0.4):
    """Make an LLM call with error handling."""
    if not _client:
        return None
    try:
        response = _client.chat.completions.create(
            model=MODEL_NAME,
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are a senior SOC detection engineer with deep knowledge of "
                        "MITRE ATT&CK, Sigma rules, and threat detection. Provide clear, "
                        "concise, technical explanations. Use plain professional language. "
                        "Avoid marketing fluff. Never use markdown formatting like ** or #."
                    ),
                },
                {"role": "user", "content": prompt},
            ],
            max_tokens=max_tokens,
            temperature=temperature,
        )
        return response.choices[0].message.content.strip()
    except Exception as e:
        print(f"⚠  Groq API call failed: {e}")
        return None


@lru_cache(maxsize=200)
def _cached_rule_explanation(title, technique_id, technique_name, tactic, issues_str):
    """Cache LLM responses to avoid duplicate API calls."""
    prompt = f"""Analyze this Sigma detection rule and explain it clearly.

Rule Title: {title}
Primary MITRE Technique: {technique_id} ({technique_name})
MITRE Tactic: {tactic}
Structural Issues: {issues_str if issues_str else 'None - rule is well-formed'}

Provide your response as exactly 4 short paragraphs (2-3 sentences each), separated by |||:

1. WHAT_IT_DETECTS: What attacker behavior does this rule detect?
2. WHY_IT_MATTERS: Why is detecting this important in a real attack scenario?
3. ATT&CK_CONTEXT: How does this map into the broader ATT&CK framework?
4. GAP_ANALYSIS: What are the rule's weaknesses (based on structural issues) and how would an analyst improve it?

Format your response EXACTLY like this (with ||| separators):
what_text|||why_text|||context_text|||gap_text"""

    response = _call_groq(prompt, max_tokens=700, temperature=0.4)
    return response


def generate_ai_rule_explanation(parsed_rule, mapped_techniques, health_issues, fallback_fn):
    """Generate AI explanation for a rule, with template fallback."""
    if not is_ai_available():
        result = fallback_fn(parsed_rule, mapped_techniques, health_issues)
        result["ai_powered"] = False
        return result

    title = parsed_rule.get("title", "Untitled Rule")
    if mapped_techniques:
        primary = mapped_techniques[0]
        tech_id = primary.get("id", "Unknown")
        tech_name = primary.get("name", "Unknown")
        tactic = primary.get("tactic", "Unknown")
    else:
        tech_id = "None"
        tech_name = "No MITRE mapping"
        tactic = "Unknown"

    issues_str = "; ".join(health_issues) if health_issues else ""

    response = _cached_rule_explanation(title, tech_id, tech_name, tactic, issues_str)

    if not response:
        result = fallback_fn(parsed_rule, mapped_techniques, health_issues)
        result["ai_powered"] = False
        return result

    parts = response.split("|||")
    if len(parts) < 4:
        result = fallback_fn(parsed_rule, mapped_techniques, health_issues)
        result["ai_powered"] = False
        return result

    return {
        "what_it_detects": parts[0].strip(),
        "why_it_matters": parts[1].strip(),
        "technique_summary": parts[2].strip(),
        "gap_summary": parts[3].strip(),
        "recommended_action": (
            f"AI-suggested next step: {parts[3].strip().split('.')[-2].strip() + '.' if '.' in parts[3] else parts[3].strip()}"
        ),
        "ai_powered": True,
    }


@lru_cache(maxsize=100)
def _cached_gap_explanation(tech_id, tech_name, tactic, is_priority):
    """Cache gap explanations."""
    priority_note = " This technique is flagged as high real-world prevalence." if is_priority else ""

    prompt = f"""A SOC team has ZERO detection coverage for this MITRE ATT&CK technique:

Technique ID: {tech_id}
Technique Name: {tech_name}
Tactic: {tactic}
{priority_note}

Explain the coverage gap in exactly 4 short parts separated by |||:

1. WHAT_IT_IS: What does this technique mean in plain English? (1-2 sentences)
2. WHY_IT_MATTERS: What can attackers achieve with this if undetected? (2 sentences)
3. DETECTION_WEAKNESS: What blind spot does this create for the SOC? (1-2 sentences)
4. RECOMMENDED_ACTION: What specific action should the team take? (2 sentences)

Format: what_text|||why_text|||weakness_text|||action_text"""

    return _call_groq(prompt, max_tokens=500, temperature=0.4)


def generate_ai_gap_explanation(tech, mitre_data, fallback_fn):
    """Generate AI explanation for a coverage gap, with template fallback."""
    if not is_ai_available():
        return fallback_fn(tech, mitre_data)

    is_priority = mitre_data.get(tech["id"], {}).get("priority") == "high"
    response = _cached_gap_explanation(tech["id"], tech["name"], tech["tactic"], is_priority)

    if not response:
        return fallback_fn(tech, mitre_data)

    parts = response.split("|||")
    if len(parts) < 4:
        return fallback_fn(tech, mitre_data)

    return {
        "what_it_is": parts[0].strip(),
        "why_it_matters": parts[1].strip(),
        "detection_weakness": parts[2].strip(),
        "recommended_action": parts[3].strip(),
    }