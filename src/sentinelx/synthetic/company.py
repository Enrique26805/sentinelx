"""The fictional company that SentinelX investigates.

Every synthetic log generator and mock data source imports from this file, so
the same users, computers and IP addresses appear consistently everywhere.

All IP addresses come from ranges reserved for documentation (RFC 5737:
192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) or private ranges (10.0.0.0/8),
and all domains end in .example (RFC 2606). None of them belong to a real
organisation, so nothing here can point at a real system.
"""

COMPANY_NAME = "Arclight Logistics"
DOMAIN = "arclight.example"  # .example is reserved: it can never be a real site

# Employees: username -> details.
# "workstation" is the computer each person normally uses.
EMPLOYEES = {
    "jsmith": {"name": "John Smith", "role": "finance", "workstation": "WS-001"},
    "pkumar": {"name": "Priya Kumar", "role": "engineering", "workstation": "WS-002"},
    "adsouza": {"name": "Anita D'Souza", "role": "hr", "workstation": "WS-003"},
    "mlopez": {"name": "Maria Lopez", "role": "sales", "workstation": "WS-004"},
    "rnair": {"name": "Rahul Nair", "role": "engineering", "workstation": "WS-005"},
    "kchen": {"name": "Kevin Chen", "role": "it_admin", "workstation": "WS-006"},
}

# Each workstation's private (internal) IP address.
WORKSTATION_IPS = {
    "WS-001": "10.10.4.21",
    "WS-002": "10.10.4.37",
    "WS-003": "10.10.4.42",
    "WS-004": "10.10.4.55",
    "WS-005": "10.10.4.63",
    "WS-006": "10.10.4.70",
}

# Systems people log in to.
SERVERS = {
    "vpn-gw-01": "VPN gateway: employees connect here when working from home",
    "dc-01": "Domain controller: checks office logins and answers DNS queries",
    "fs-01": "File server: shared department folders",
    "scan-01": "IT vulnerability scanner: runs approved internal scans",
}

# Addresses of those systems. The VPN gateway's address is the public side
# that home users (and attackers) connect to.
SERVER_IPS = {
    "vpn-gw-01": "198.51.100.1",
    "dc-01": "10.10.1.10",
    "fs-01": "10.10.1.20",
    "scan-01": "10.10.1.5",
}

# Internal addresses the VPN hands out to connected users.
VPN_POOL_PREFIX = "10.10.200."

# Public IPs employees use from home. Taken from 198.51.100.0/24,
# a range reserved for documentation, so it belongs to no real computer.
HOME_IPS = {
    "jsmith": "198.51.100.10",
    "pkumar": "198.51.100.11",
    "adsouza": "198.51.100.12",
    "mlopez": "198.51.100.13",
    "rnair": "198.51.100.14",
    "kchen": "198.51.100.15",
}

# Cloud services employees use every day (fictional).
SAAS_SERVICES = {
    "mail.cloudsuite.example": "198.51.100.101",
    "docs.cloudsuite.example": "198.51.100.102",
    "chat.teamtalk.example": "198.51.100.103",
    "crm.salesdesk.example": "198.51.100.104",
    "git.codehost.example": "198.51.100.105",
}

# Attacker IPs, from 203.0.113.0/24 (another documentation range).
ATTACKER_IPS = {
    "brute_force": "203.0.113.45",
    "password_spray": "203.0.113.77",
    "exfil_server": "203.0.113.200",
    "malware_c2": "203.0.113.150",
    "injection_probe": "203.0.113.99",
}

# An address the IT admin's stolen account was used from (TEST-NET-1).
CREDENTIAL_MISUSE_IP = "192.0.2.50"

# Fictional infrastructure the attackers use, with what the mock
# threat-intelligence service "knows" about each item.
MALICIOUS_DOMAINS = {
    "invoice-portal.example": {
        "resolves_to": ATTACKER_IPS["malware_c2"],
        "category": "malware_delivery",
        "reason": "Simulated phishing site that hosts a fake invoice update.",
    },
    "cdn-sync.example": {
        "resolves_to": ATTACKER_IPS["exfil_server"],
        "category": "exfiltration",
        "reason": "Simulated file-sync service used to steal data.",
    },
}

# Fake SHA-256 values: 64 hex characters, made up for this lab.
MALICIOUS_HASHES = {
    "4f1c9a2e7b3d5c8e0a6f9b1d2c4e7a8b0c3d5e7f9a1b2c4d6e8f0a2b4c6d8e0f": {
        "file_name": "invoice_update.exe",
        "family": "SimLoader",
        "reason": "Simulated downloader dropped by the phishing scenario.",
    },
    "9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d": {
        "file_name": "rc.exe",
        "family": "SimSync",
        "reason": "Simulated file-copy tool used for data theft in the VPN scenario.",
    },
}

# Approved changes an analyst should know about. A scan from scan-01 inside
# this window is expected, so it should not be treated as an attack.
APPROVED_CHANGES = [
    {
        "change_id": "CHG-1042",
        "title": "Quarterly internal vulnerability scan",
        "source_ip": SERVER_IPS["scan-01"],
        "window_start": "2026-10-08T09:30:00Z",
        "window_end": "2026-10-08T11:30:00Z",
        "owner": "kchen",
    }
]

# Ports the internal network normally uses; anything else is worth a look.
EXPECTED_PORTS = {53, 88, 389, 443, 445}
