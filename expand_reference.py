"""
SigmaSight Reference Set Auto-Expander
Scans mapped_rules.json for unknown technique IDs and auto-adds them
to mitre_tactics.json using a built-in curated MITRE lookup.
"""
import json
import os


# Curated MITRE ATT&CK technique lookup (Windows-relevant subset)
# Sourced from official MITRE ATT&CK v14+
MITRE_TECHNIQUE_LOOKUP = {
    # Execution
    "T1053.002": {"name": "At", "tactic": "Persistence"},
    "T1053": {"name": "Scheduled Task/Job", "tactic": "Persistence"},
    "T1059.002": {"name": "AppleScript", "tactic": "Execution"},
    "T1106": {"name": "Native API", "tactic": "Execution"},
    "T1204.001": {"name": "Malicious Link", "tactic": "Execution"},
    "T1204.002": {"name": "Malicious File", "tactic": "Execution"},

    # Persistence
    "T1037.001": {"name": "Logon Script (Windows)", "tactic": "Persistence"},
    "T1197": {"name": "BITS Jobs", "tactic": "Defense Evasion"},
    "T1505.002": {"name": "Transport Agent", "tactic": "Persistence"},
    "T1505.003": {"name": "Web Shell", "tactic": "Persistence"},
    "T1505.004": {"name": "IIS Components", "tactic": "Persistence"},
    "T1543": {"name": "Create or Modify System Process", "tactic": "Persistence"},
    "T1546": {"name": "Event Triggered Execution", "tactic": "Privilege Escalation"},
    "T1546.001": {"name": "Change Default File Association", "tactic": "Persistence"},
    "T1547": {"name": "Boot or Logon Autostart Execution", "tactic": "Persistence"},
    "T1574": {"name": "Hijack Execution Flow", "tactic": "Persistence"},
    "T1574.005": {"name": "Executable Installer File Permissions Weakness", "tactic": "Privilege Escalation"},
    "T1574.008": {"name": "Path Interception by Search Order Hijacking", "tactic": "Persistence"},

    # Privilege Escalation
    "T1134.003": {"name": "Make and Impersonate Token", "tactic": "Defense Evasion"},
    "T1134.004": {"name": "Parent PID Spoofing", "tactic": "Defense Evasion"},

    # Defense Evasion
    "T1027.003": {"name": "Steganography", "tactic": "Defense Evasion"},
    "T1027.004": {"name": "Compile After Delivery", "tactic": "Defense Evasion"},
    "T1027.009": {"name": "Embedded Payloads", "tactic": "Defense Evasion"},
    "T1036.002": {"name": "Right-to-Left Override", "tactic": "Defense Evasion"},
    "T1070": {"name": "Indicator Removal", "tactic": "Defense Evasion"},
    "T1070.003": {"name": "Clear Command History", "tactic": "Defense Evasion"},
    "T1070.004": {"name": "File Deletion", "tactic": "Defense Evasion"},
    "T1070.005": {"name": "Network Share Connection Removal", "tactic": "Defense Evasion"},
    "T1218.002": {"name": "Control Panel", "tactic": "Defense Evasion"},
    "T1218.003": {"name": "CMSTP", "tactic": "Defense Evasion"},
    "T1222.001": {"name": "Windows File and Directory Permissions Modification", "tactic": "Defense Evasion"},
    "T1550.003": {"name": "Pass the Ticket", "tactic": "Defense Evasion"},
    "T1553.005": {"name": "Mark-of-the-Web Bypass", "tactic": "Defense Evasion"},
    "T1562": {"name": "Impair Defenses", "tactic": "Defense Evasion"},
    "T1562.004": {"name": "Disable or Modify System Firewall", "tactic": "Defense Evasion"},
    "T1564": {"name": "Hide Artifacts", "tactic": "Defense Evasion"},
    "T1564.003": {"name": "Hidden Window", "tactic": "Defense Evasion"},
    "T1622": {"name": "Debugger Evasion", "tactic": "Defense Evasion"},
    "T1689": {"name": "Abuse Elevation Control Mechanism", "tactic": "Privilege Escalation"},

    # Credential Access
    "T1110.001": {"name": "Password Guessing", "tactic": "Credential Access"},
    "T1110.002": {"name": "Password Cracking", "tactic": "Credential Access"},
    "T1187": {"name": "Forced Authentication", "tactic": "Credential Access"},
    "T1557": {"name": "Adversary-in-the-Middle", "tactic": "Credential Access"},
    "T1557.001": {"name": "LLMNR/NBT-NS Poisoning and SMB Relay", "tactic": "Credential Access"},
    "T1649": {"name": "Steal or Forge Authentication Certificates", "tactic": "Credential Access"},

    # Discovery
    "T1120": {"name": "Peripheral Device Discovery", "tactic": "Discovery"},
    "T1135": {"name": "Network Share Discovery", "tactic": "Discovery"},
    "T1482": {"name": "Domain Trust Discovery", "tactic": "Discovery"},
    "T1518": {"name": "Software Discovery", "tactic": "Discovery"},
    "T1518.001": {"name": "Security Software Discovery", "tactic": "Discovery"},
    "T1526": {"name": "Cloud Service Discovery", "tactic": "Discovery"},

    # Lateral Movement
    "T1021.004": {"name": "SSH", "tactic": "Lateral Movement"},

    # Collection
    "T1074": {"name": "Data Staged", "tactic": "Collection"},
    "T1114": {"name": "Email Collection", "tactic": "Collection"},
    "T1123": {"name": "Audio Capture", "tactic": "Collection"},
    "T1185": {"name": "Browser Session Hijacking", "tactic": "Collection"},

    # Command and Control
    "T1071.004": {"name": "DNS", "tactic": "Command and Control"},
    "T1090.003": {"name": "Multi-hop Proxy", "tactic": "Command and Control"},
    "T1095": {"name": "Non-Application Layer Protocol", "tactic": "Command and Control"},
    "T1102": {"name": "Web Service", "tactic": "Command and Control"},
    "T1102.002": {"name": "Bidirectional Communication", "tactic": "Command and Control"},
    "T1176.001": {"name": "Browser Extensions", "tactic": "Persistence"},

    # Exfiltration
    "T1048.001": {"name": "Exfiltration Over Symmetric Encrypted Non-C2 Protocol", "tactic": "Exfiltration"},
    "T1567": {"name": "Exfiltration Over Web Service", "tactic": "Exfiltration"},

    # Impact
    "T1485": {"name": "Data Destruction", "tactic": "Impact"},
    "T1486": {"name": "Data Encrypted for Impact", "tactic": "Impact"},
    "T1491.001": {"name": "Internal Defacement", "tactic": "Impact"},

    # Resource Development
    "T1587": {"name": "Develop Capabilities", "tactic": "Resource Development"},
    "T1195.002": {"name": "Compromise Software Supply Chain", "tactic": "Initial Access"},

    # Initial Access
    "T1133": {"name": "External Remote Services", "tactic": "Initial Access"},

    # Additional common
    "T1201": {"name": "Password Policy Discovery", "tactic": "Discovery"},
    "T1542.003": {"name": "Bootkit", "tactic": "Persistence"},
    "T1569": {"name": "System Services", "tactic": "Execution"},

    # Additional techniques (Phase 1 bonus)
    "T1021.005": {"name": "VNC", "tactic": "Lateral Movement"},
    "T1036.004": {"name": "Masquerade Task or Service", "tactic": "Defense Evasion"},
    "T1036.007": {"name": "Double File Extension", "tactic": "Defense Evasion"},
    "T1039": {"name": "Data from Network Shared Drive", "tactic": "Collection"},
    "T1048.003": {"name": "Exfiltration Over Unencrypted Non-C2 Protocol", "tactic": "Exfiltration"},
    "T1071.001": {"name": "Web Protocols", "tactic": "Command and Control"},
    "T1072": {"name": "Software Deployment Tools", "tactic": "Lateral Movement"},
    "T1078.002": {"name": "Domain Accounts", "tactic": "Persistence"},
    "T1119": {"name": "Automated Collection", "tactic": "Collection"},
    "T1204": {"name": "User Execution", "tactic": "Execution"},
    "T1204.004": {"name": "Malicious Copy and Paste", "tactic": "Execution"},
    "T1211": {"name": "Exploitation for Defense Evasion", "tactic": "Defense Evasion"},
    "T1212": {"name": "Exploitation for Credential Access", "tactic": "Credential Access"},
    "T1505.005": {"name": "Terminal Services DLL", "tactic": "Persistence"},
    "T1528": {"name": "Steal Application Access Token", "tactic": "Credential Access"},
    "T1529": {"name": "System Shutdown/Reboot", "tactic": "Impact"},
    "T1539": {"name": "Steal Web Session Cookie", "tactic": "Credential Access"},
    "T1542.001": {"name": "System Firmware", "tactic": "Persistence"},
    "T1546.002": {"name": "Screensaver", "tactic": "Persistence"},
    "T1546.003": {"name": "Windows Management Instrumentation Event Subscription", "tactic": "Persistence"},
    "T1546.011": {"name": "Application Shimming", "tactic": "Persistence"},
    "T1546.015": {"name": "Component Object Model Hijacking", "tactic": "Persistence"},
    "T1547.002": {"name": "Authentication Package", "tactic": "Persistence"},
    "T1547.010": {"name": "Port Monitors", "tactic": "Persistence"},
    "T1547.014": {"name": "Active Setup", "tactic": "Persistence"},
    "T1552": {"name": "Unsecured Credentials", "tactic": "Credential Access"},
    "T1553": {"name": "Subvert Trust Controls", "tactic": "Defense Evasion"},
    "T1555.004": {"name": "Windows Credential Manager", "tactic": "Credential Access"},
    "T1564.006": {"name": "Run Virtual Instance", "tactic": "Defense Evasion"},
    "T1574.007": {"name": "Path Interception by PATH Environment Variable", "tactic": "Persistence"},
    "T1608": {"name": "Stage Capabilities", "tactic": "Resource Development"},
}


def expand_reference(mapped_rules_path="mapped_rules.json",
                     mitre_path="mitre_tactics.json"):
    """Add missing technique IDs to mitre_tactics.json."""
    if not os.path.exists(mapped_rules_path):
        print(f"❌ {mapped_rules_path} not found. Run parser.py first.")
        return

    with open(mapped_rules_path, "r", encoding="utf-8") as f:
        mapped_rules = json.load(f)

    with open(mitre_path, "r", encoding="utf-8") as f:
        mitre_data = json.load(f)

    # Collect all unknown IDs
    unknown_ids = set()
    for rule in mapped_rules:
        for tech in rule.get("mapped_techniques", []):
            if tech.get("tactic") == "Unknown" and tech.get("valid", True):
                unknown_ids.add(tech["id"])

    print(f"🔍 Found {len(unknown_ids)} unknown technique IDs in your rules")

    added = []
    still_missing = []
    for tid in sorted(unknown_ids):
        if tid in MITRE_TECHNIQUE_LOOKUP:
            mitre_data[tid] = MITRE_TECHNIQUE_LOOKUP[tid]
            added.append(tid)
        else:
            still_missing.append(tid)

    if added:
        # Sort mitre_data by technique ID for cleanliness
        sorted_mitre = dict(sorted(mitre_data.items()))
        with open(mitre_path, "w", encoding="utf-8") as f:
            json.dump(sorted_mitre, f, indent=2)
        print(f"✅ Added {len(added)} techniques to {mitre_path}:")
        for tid in added:
            info = MITRE_TECHNIQUE_LOOKUP[tid]
            print(f"    + {tid} — {info['name']} ({info['tactic']})")

    if still_missing:
        print(f"\n⚠  {len(still_missing)} techniques not in built-in lookup:")
        for tid in still_missing:
            print(f"    ? {tid}")
        print("\n   Add these manually to MITRE_TECHNIQUE_LOOKUP or mitre_tactics.json")

    print(f"\n📊 Reference set now has {len(mitre_data)} techniques")


if __name__ == "__main__":
    expand_reference()