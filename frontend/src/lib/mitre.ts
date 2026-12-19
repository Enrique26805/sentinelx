/** An ATT&CK technique with its tactic (the attacker goal it serves). */
export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
}

/** The ATT&CK techniques used by the synthetic lab's scenarios. */
export const MITRE_TECHNIQUES: Record<string, MitreTechnique> = {
  T1021_001: { id: "T1021.001", name: "Remote Desktop Protocol", tactic: "Lateral Movement" },
  T1033: { id: "T1033", name: "System Owner/User Discovery", tactic: "Discovery" },
  T1059_001: { id: "T1059.001", name: "PowerShell", tactic: "Execution" },
  T1069_002: { id: "T1069.002", name: "Domain Groups", tactic: "Discovery" },
  T1071_001: { id: "T1071.001", name: "Web Protocols", tactic: "Command and Control" },
  T1078: { id: "T1078", name: "Valid Accounts", tactic: "Initial Access" },
  T1098: { id: "T1098", name: "Account Manipulation", tactic: "Persistence" },
  T1110: { id: "T1110", name: "Brute Force", tactic: "Credential Access" },
  T1110_001: { id: "T1110.001", name: "Password Guessing", tactic: "Credential Access" },
  T1110_003: { id: "T1110.003", name: "Password Spraying", tactic: "Credential Access" },
  T1136_002: { id: "T1136.002", name: "Domain Account", tactic: "Persistence" },
  T1204_002: { id: "T1204.002", name: "Malicious File", tactic: "Execution" },
  T1547_001: { id: "T1547.001", name: "Registry Run Keys", tactic: "Persistence" },
  T1566_001: { id: "T1566.001", name: "Spearphishing Attachment", tactic: "Initial Access" },
  T1567_002: { id: "T1567.002", name: "Exfiltration to Cloud Storage", tactic: "Exfiltration" },
};

/** Look up a technique by its ATT&CK id, e.g. "T1110.001". */
export function technique(id: string): MitreTechnique {
  const found = MITRE_TECHNIQUES[id.replace(".", "_")];
  if (!found) throw new Error(`Unknown ATT&CK technique in mock data: ${id}`);
  return found;
}

/**
 * The tactic for a technique id, if we know it. The API sends only id and
 * name; the dashboard adds the tactic so analysts can see where in an attack
 * each step sits. Sub-techniques fall back to their parent (T1110.004 -> T1110).
 */
export function tacticFor(id: string): string | undefined {
  return (
    MITRE_TECHNIQUES[id.replace(".", "_")]?.tactic ??
    MITRE_TECHNIQUES[id.split(".")[0]]?.tactic
  );
}

/** ATT&CK tactics in the order an attack usually unfolds. */
export const TACTIC_ORDER = [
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
];
