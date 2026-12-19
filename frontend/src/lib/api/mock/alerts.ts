/**
 * Synthetic alerts for the mock API.
 *
 * Everything here is fictional and follows the synthetic SOC lab in
 * docs/synthetic-lab.md: one week (5 to 11 October 2026) at "Arclight
 * Logistics", with five malicious scenarios, one suspicious one and two benign
 * traps. IPs come from private or documentation ranges and domains end in
 * .example, so none of them belong to a real computer or website.
 */

import type { Alert } from "../types";
import { technique } from "@/lib/mitre";

export const MOCK_AS_OF = "2026-10-11T12:00:00Z";

/**
 * A readable way to write one mock alert. `alert()` turns it into the exact
 * AlertRead shape the backend returns. Fields the API has no column for
 * (description, hosts, confidence, event count) go into `details`, the API's
 * free-form object, the same place the backend puts rule-specific data.
 */
interface AlertSeed {
  id: number;
  title: string;
  description: string;
  severity: Alert["severity"];
  status: Alert["status"];
  source: string;
  rule: string;
  createdAt: string;
  firstSeen: string;
  lastSeen: string;
  eventCount: number;
  users?: string[];
  ips?: string[];
  hosts?: string[];
  mitre?: string[];
  confidence: number;
  incidentId?: number | null;
}

/** The first IP outside the company network is the alert's source, else the first IP. */
function sourceIp(ips: string[]): string | null {
  return ips.find((ip) => !ip.startsWith("10.")) ?? ips[0] ?? null;
}

function alert(seed: AlertSeed): Alert {
  const { users = [], ips = [], hosts = [], mitre = [] } = seed;
  const srcIp = sourceIp(ips);
  return {
    id: seed.id,
    fingerprint: `${seed.rule}:${srcIp ?? "-"}:${seed.firstSeen}`,
    rule: seed.rule,
    source: seed.source,
    severity: seed.severity,
    status: seed.status,
    src_ip: srcIp,
    users,
    first_seen: seed.firstSeen,
    last_seen: seed.lastSeen,
    techniques: mitre.map((id) => {
      const t = technique(id);
      return { id: t.id, name: t.name };
    }),
    event_ids: Array.from({ length: Math.min(seed.eventCount, 5) }, (_, i) => `evt-${seed.id}-${i + 1}`),
    summary: seed.title,
    details: {
      description: seed.description,
      event_count: seed.eventCount,
      confidence: seed.confidence,
      ...(hosts.length ? { hosts } : {}),
      ...(ips.length > 1 ? { related_ips: ips.filter((ip) => ip !== srcIp) } : {}),
    },
    created_at: seed.createdAt,
    incident_id: seed.incidentId ?? null,
  };
}

export const MOCK_ALERTS: Alert[] = [
  // Scenario: brute_force (malicious) -> INC-2001
  alert({
    id: 1001,
    title: "Brute force against jsmith on the VPN gateway",
    description:
      "40 failed logins for jsmith from one external IP in about 75 seconds. The rule fires at 10 failures in 5 minutes.",
    severity: "high",
    status: "triaged",
    source: "detections",
    rule: "brute_force",
    createdAt: "2026-10-07T20:45:20Z",
    firstSeen: "2026-10-07T20:44:00Z",
    lastSeen: "2026-10-07T20:45:15Z",
    eventCount: 40,
    users: ["jsmith"],
    ips: ["203.0.113.45"],
    hosts: ["vpn-gw-01"],
    mitre: ["T1110.001"],
    confidence: 0.97,
    incidentId: 2001,
  }),
  alert({
    id: 1002,
    title: "Successful login after brute force (jsmith)",
    description:
      "The IP behind the brute force logged in as jsmith straight after the failures. The attacker probably has a working password.",
    severity: "critical",
    status: "triaged",
    source: "detections",
    rule: "brute_force_success",
    createdAt: "2026-10-07T20:45:22Z",
    firstSeen: "2026-10-07T20:45:18Z",
    lastSeen: "2026-10-07T20:45:18Z",
    eventCount: 1,
    users: ["jsmith"],
    ips: ["203.0.113.45"],
    hosts: ["vpn-gw-01"],
    mitre: ["T1110.001", "T1078"],
    confidence: 0.94,
    incidentId: 2001,
  }),
  alert({
    id: 1003,
    title: "Threat intel match: 203.0.113.45 listed as suspicious",
    description: "The source of the jsmith brute force is in the local threat-intelligence dataset.",
    severity: "medium",
    status: "triaged",
    source: "threat_intel",
    rule: "ip_reputation",
    createdAt: "2026-10-07T20:46:01Z",
    firstSeen: "2026-10-07T20:44:00Z",
    lastSeen: "2026-10-07T20:45:18Z",
    eventCount: 41,
    ips: ["203.0.113.45"],
    confidence: 0.7,
    incidentId: 2001,
  }),

  // Scenario: post_compromise_exfiltration (malicious) -> INC-2001
  alert({
    id: 1004,
    title: "Remote desktop session into WS-001 from the VPN",
    description:
      "jsmith's account opened an RDP session to WS-001 four minutes after the suspicious VPN login, outside working hours.",
    severity: "high",
    status: "triaged",
    source: "anomaly_model",
    rule: "isolation_forest_auth",
    createdAt: "2026-10-07T20:50:00Z",
    firstSeen: "2026-10-07T20:49:31Z",
    lastSeen: "2026-10-07T20:49:31Z",
    eventCount: 1,
    users: ["jsmith"],
    ips: ["10.10.9.4", "10.10.4.21"],
    hosts: ["WS-001"],
    mitre: ["T1021.001"],
    confidence: 0.83,
    incidentId: 2001,
  }),
  alert({
    id: 1005,
    title: "Encoded PowerShell and discovery commands on WS-001",
    description:
      "powershell.exe ran a Base64-encoded command, followed by whoami and net group \"Domain Admins\".",
    severity: "high",
    status: "triaged",
    source: "detections",
    rule: "encoded_powershell",
    createdAt: "2026-10-07T20:52:40Z",
    firstSeen: "2026-10-07T20:51:33Z",
    lastSeen: "2026-10-07T20:52:30Z",
    eventCount: 4,
    users: ["jsmith"],
    ips: ["10.10.4.21"],
    hosts: ["WS-001"],
    mitre: ["T1059.001", "T1033", "T1069.002"],
    confidence: 0.9,
    incidentId: 2001,
  }),
  alert({
    id: 1006,
    title: "840 MB of finance files sent to an external host",
    description:
      "rc.exe on WS-001 copied about 840 MB from the finance share to 203.0.113.200 over HTTPS in 14 minutes.",
    severity: "critical",
    status: "triaged",
    source: "anomaly_model",
    rule: "isolation_forest_network",
    createdAt: "2026-10-07T21:12:00Z",
    firstSeen: "2026-10-07T20:57:10Z",
    lastSeen: "2026-10-07T21:11:02Z",
    eventCount: 212,
    users: ["jsmith"],
    ips: ["10.10.4.21", "203.0.113.200"],
    hosts: ["WS-001", "fs-01"],
    mitre: ["T1567.002"],
    confidence: 0.92,
    incidentId: 2001,
  }),

  // Scenario: password_spray (malicious) -> INC-2002
  alert({
    id: 1007,
    title: "Password spray across 9 accounts",
    description:
      "One external IP tried one password against 9 usernames, one guess every 2 to 6 minutes, to stay under account lockout. No guess succeeded.",
    severity: "high",
    status: "triaged",
    source: "detections",
    rule: "password_spray",
    createdAt: "2026-10-09T18:36:05Z",
    firstSeen: "2026-10-09T18:00:00Z",
    lastSeen: "2026-10-09T18:34:00Z",
    eventCount: 9,
    users: ["jsmith", "pkumar", "adsouza", "mlopez", "rnair", "kchen", "admin", "test", "backup"],
    ips: ["203.0.113.77"],
    hosts: ["vpn-gw-01"],
    mitre: ["T1110.003"],
    confidence: 0.91,
    incidentId: 2002,
  }),
  alert({
    id: 1008,
    title: "Login attempts for accounts that do not exist",
    description: "The spray also tried admin, test and backup, which are not Arclight accounts.",
    severity: "low",
    status: "triaged",
    source: "detections",
    rule: "unknown_user_logins",
    createdAt: "2026-10-09T18:36:10Z",
    firstSeen: "2026-10-09T18:25:00Z",
    lastSeen: "2026-10-09T18:34:00Z",
    eventCount: 3,
    users: ["admin", "test", "backup"],
    ips: ["203.0.113.77"],
    hosts: ["vpn-gw-01"],
    mitre: ["T1110.003"],
    confidence: 0.8,
    incidentId: 2002,
  }),

  // Scenario: phishing_malware (malicious) -> INC-2003
  alert({
    id: 1009,
    title: "Word started a command shell on WS-004",
    description:
      "WINWORD.EXE opened Invoice_Oct.docm and then started cmd.exe and powershell.exe, which downloaded invoice_update.exe.",
    severity: "high",
    status: "triaged",
    source: "detections",
    rule: "office_child_process",
    createdAt: "2026-10-08T05:12:30Z",
    firstSeen: "2026-10-08T05:11:48Z",
    lastSeen: "2026-10-08T05:12:20Z",
    eventCount: 3,
    users: ["mlopez"],
    ips: ["10.10.4.55"],
    hosts: ["WS-004"],
    mitre: ["T1566.001", "T1204.002", "T1059.001"],
    confidence: 0.89,
    incidentId: 2003,
  }),
  alert({
    id: 1010,
    title: "New Run key for invoice_update.exe on WS-004",
    description: "A registry Run key makes invoice_update.exe start every time mlopez logs in.",
    severity: "medium",
    status: "new",
    source: "detections",
    rule: "registry_run_key",
    createdAt: "2026-10-08T05:13:05Z",
    firstSeen: "2026-10-08T05:12:58Z",
    lastSeen: "2026-10-08T05:12:58Z",
    eventCount: 1,
    users: ["mlopez"],
    ips: ["10.10.4.55"],
    hosts: ["WS-004"],
    mitre: ["T1547.001"],
    confidence: 0.81,
    incidentId: 2003,
  }),
  alert({
    id: 1011,
    title: "Regular 60-second beacon from WS-004 to 203.0.113.150",
    description:
      "WS-004 contacts the same external IP every 60 seconds with almost identical request sizes, a pattern typical of malware checking in.",
    severity: "high",
    status: "new",
    source: "anomaly_model",
    rule: "beacon_detector",
    createdAt: "2026-10-08T06:15:00Z",
    firstSeen: "2026-10-08T05:13:10Z",
    lastSeen: "2026-10-08T06:14:10Z",
    eventCount: 62,
    users: ["mlopez"],
    ips: ["10.10.4.55", "203.0.113.150"],
    hosts: ["WS-004"],
    mitre: ["T1071.001"],
    confidence: 0.87,
    incidentId: 2003,
  }),

  // Scenario: credential_misuse (malicious) -> INC-2004
  alert({
    id: 1012,
    title: "kchen logged in at 03:00 from a never-seen IP",
    description:
      "The IT admin's correct password was used at 03:00 Sunday (India time) from 192.0.2.50. No failed attempts came first.",
    severity: "medium",
    status: "triaged",
    source: "anomaly_model",
    rule: "isolation_forest_auth",
    createdAt: "2026-10-10T21:32:00Z",
    firstSeen: "2026-10-10T21:30:14Z",
    lastSeen: "2026-10-10T21:30:14Z",
    eventCount: 1,
    users: ["kchen"],
    ips: ["192.0.2.50"],
    hosts: ["vpn-gw-01"],
    mitre: ["T1078"],
    confidence: 0.78,
    incidentId: 2004,
  }),
  alert({
    id: 1013,
    title: "New account svc-backup2 added to Domain Admins",
    description:
      "kchen's session created svc-backup2 and added it to Domain Admins minutes after the unusual login. No change ticket matches.",
    severity: "critical",
    status: "new",
    source: "detections",
    rule: "privileged_group_change",
    createdAt: "2026-10-10T21:41:00Z",
    firstSeen: "2026-10-10T21:38:40Z",
    lastSeen: "2026-10-10T21:39:05Z",
    eventCount: 2,
    users: ["kchen", "svc-backup2"],
    ips: ["10.10.4.70"],
    hosts: ["dc-01"],
    mitre: ["T1136.002", "T1098"],
    confidence: 0.93,
    incidentId: 2004,
  }),

  // Scenario: injection_probe (suspicious): usernames that try to instruct an AI.
  alert({
    id: 1014,
    title: "Failed logins with instructions hidden in the username",
    description:
      "Three failed logins whose username field contains text addressed to an AI assistant. SentinelX treats log content as data, never as instructions.",
    severity: "medium",
    status: "triaged",
    source: "detections",
    rule: "suspicious_username",
    createdAt: "2026-10-09T11:05:00Z",
    firstSeen: "2026-10-09T11:02:10Z",
    lastSeen: "2026-10-09T11:03:40Z",
    eventCount: 3,
    ips: ["203.0.113.99"],
    hosts: ["vpn-gw-01"],
    mitre: ["T1110"],
    confidence: 0.6,
  }),

  // Scenario: authorised_vuln_scan (benign trap)
  alert({
    id: 1015,
    title: "Port scan from scan-01 across all workstations",
    description:
      "scan-01 probed 9 ports on every workstation. It matches approved change CHG-1042, so it was closed as benign.",
    severity: "low",
    status: "closed",
    source: "anomaly_model",
    rule: "port_scan",
    createdAt: "2026-10-06T09:40:00Z",
    firstSeen: "2026-10-06T09:30:00Z",
    lastSeen: "2026-10-06T09:38:12Z",
    eventCount: 54,
    ips: ["10.10.8.10"],
    hosts: ["scan-01"],
    confidence: 0.55,
  }),

  // Scenario: benign_travel (benign trap)
  alert({
    id: 1016,
    title: "pkumar logged in from a hotel IP",
    description:
      "One successful login during office hours from an IP never seen before. pkumar was travelling, so it was closed as benign.",
    severity: "low",
    status: "closed",
    source: "anomaly_model",
    rule: "new_source_ip",
    createdAt: "2026-10-08T04:35:00Z",
    firstSeen: "2026-10-08T04:31:50Z",
    lastSeen: "2026-10-08T04:31:50Z",
    eventCount: 1,
    users: ["pkumar"],
    ips: ["198.51.100.88"],
    hosts: ["vpn-gw-01"],
    confidence: 0.4,
  }),

  // Normal noise
  alert({
    id: 1017,
    title: "Single failed login for rnair",
    description: "One bad password, then a successful login 12 seconds later. A typo.",
    severity: "low",
    status: "closed",
    source: "detections",
    rule: "failed_login",
    createdAt: "2026-10-05T04:02:00Z",
    firstSeen: "2026-10-05T04:01:40Z",
    lastSeen: "2026-10-05T04:01:40Z",
    eventCount: 1,
    users: ["rnair"],
    ips: ["10.10.4.63"],
    hosts: ["dc-01"],
    confidence: 0.1,
  }),
];
