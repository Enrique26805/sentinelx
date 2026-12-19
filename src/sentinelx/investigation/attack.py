"""MITRE ATT&CK techniques that SentinelX can recognise in the lab.

ATT&CK (https://attack.mitre.org) is a public catalogue of attacker
behaviour. Each technique has an ID such as T1110.001 and belongs to one or
more tactics (the attacker's goal at that step). Where a technique has several
tactics, the one most relevant to how it appears in SentinelX is listed.
"""

TECHNIQUES: dict[str, tuple[str, str]] = {
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1021.001": ("Remote Services: Remote Desktop Protocol", "Lateral Movement"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "Execution"),
    "T1033": ("System Owner/User Discovery", "Discovery"),
    "T1069.002": ("Permission Groups Discovery: Domain Groups", "Discovery"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1567.002": ("Exfiltration Over Web Service: Exfiltration to Cloud Storage", "Exfiltration"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1566.001": ("Phishing: Spearphishing Attachment", "Initial Access"),
    "T1204.002": ("User Execution: Malicious File", "Execution"),
    "T1547.001": (
        "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
        "Persistence",
    ),
    "T1071.001": ("Application Layer Protocol: Web Protocols", "Command and Control"),
    "T1136.002": ("Create Account: Domain Account", "Persistence"),
    "T1098": ("Account Manipulation", "Persistence"),
}

# Order tactics follow in the ATT&CK Enterprise matrix, for sorting.
TACTIC_ORDER = [
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]


def describe(technique_id: str) -> tuple[str, str]:
    return TECHNIQUES.get(technique_id, (technique_id, "Unknown"))
