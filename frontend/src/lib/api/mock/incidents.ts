/**
 * Synthetic incidents and their notes for the mock API, following the
 * synthetic lab's malicious scenarios. Alerts link to these by incident_id.
 */

import type { Incident, Note } from "../types";

type IncidentRow = Omit<Incident, "alerts" | "notes">;

export const MOCK_INCIDENTS: IncidentRow[] = [
  {
    id: 2001,
    title: "jsmith account taken over and finance data sent out",
    description:
      "A brute force on the VPN gateway gave an attacker jsmith's password. The same night they used remote desktop into WS-001, ran discovery commands and copied about 840 MB of finance files to an external host.",
    severity: "critical",
    status: "investigating",
    case_ref: "INC-0001",
    created_at: "2026-10-07T20:47:00Z",
    updated_at: "2026-10-08T03:15:00Z",
  },
  {
    id: 2002,
    title: "Password spray against the VPN gateway",
    description:
      "One external IP tried one password against nine usernames. No guess succeeded; the IP is blocked at the gateway.",
    severity: "high",
    status: "contained",
    case_ref: null,
    created_at: "2026-10-09T18:40:00Z",
    updated_at: "2026-10-10T06:00:00Z",
  },
  {
    id: 2003,
    title: "Phishing attachment installed malware on WS-004",
    description:
      "mlopez opened a macro-enabled invoice. It downloaded invoice_update.exe, which persists through a Run key and checks in with an external server every minute.",
    severity: "high",
    status: "open",
    case_ref: "INC-0002",
    created_at: "2026-10-08T05:20:00Z",
    updated_at: "2026-10-08T06:20:00Z",
  },
  {
    id: 2004,
    title: "kchen's credentials used to create a hidden domain admin",
    description:
      "The IT admin's real password was used at 03:00 India time from an unknown IP, and the session created svc-backup2 and added it to Domain Admins.",
    severity: "critical",
    status: "open",
    case_ref: null,
    created_at: "2026-10-10T21:45:00Z",
    updated_at: "2026-10-10T21:45:00Z",
  },
];

let noteId = 5000;
const note = (
  incident_id: number,
  created_at: string,
  kind: string,
  message: string,
  data: Record<string, unknown> = {},
): Note => ({ id: ++noteId, incident_id, created_at, kind, message, data });

export const MOCK_NOTES: Note[] = [
  note(2001, "2026-10-07T20:47:00Z", "created", "Incident opened."),
  note(2001, "2026-10-07T20:47:01Z", "alert_linked", "Linked alert 1001: Brute force against jsmith on the VPN gateway", { alert_id: 1001 }),
  note(2001, "2026-10-07T20:47:01Z", "alert_linked", "Linked alert 1002: Successful login after brute force (jsmith)", { alert_id: 1002 }),
  note(2001, "2026-10-07T21:05:00Z", "comment", "Called jsmith: he was asleep and did not log in. Treating the VPN session as the attacker."),
  note(2001, "2026-10-07T21:14:00Z", "alert_linked", "Linked alert 1006: 840 MB of finance files sent to an external host", { alert_id: 1006 }),
  note(2001, "2026-10-07T21:15:00Z", "status_change", "Status changed from open to investigating.", { from: "open", to: "investigating" }),
  note(2001, "2026-10-07T21:15:30Z", "severity_change", "Severity changed from high to critical.", { from: "high", to: "critical" }),
  note(2001, "2026-10-08T03:15:00Z", "comment", "Requested approval to isolate WS-001 and reset jsmith's password. Waiting for the incident lead."),
  note(2002, "2026-10-09T18:40:00Z", "created", "Incident opened."),
  note(2002, "2026-10-09T18:40:01Z", "alert_linked", "Linked alert 1007: Password spray across 9 accounts", { alert_id: 1007 }),
  note(2002, "2026-10-09T19:02:00Z", "comment", "No successful logins from 203.0.113.77. Checked all nine accounts."),
  note(2002, "2026-10-10T06:00:00Z", "status_change", "Status changed from open to contained.", { from: "open", to: "contained" }),
  note(2003, "2026-10-08T05:20:00Z", "created", "Incident opened."),
  note(2003, "2026-10-08T05:20:01Z", "alert_linked", "Linked alert 1009: Word started a command shell on WS-004", { alert_id: 1009 }),
  note(2003, "2026-10-08T06:20:00Z", "alert_linked", "Linked alert 1011: Regular 60-second beacon from WS-004 to 203.0.113.150", { alert_id: 1011 }),
  note(2004, "2026-10-10T21:45:00Z", "created", "Incident opened."),
  note(2004, "2026-10-10T21:45:01Z", "alert_linked", "Linked alert 1013: New account svc-backup2 added to Domain Admins", { alert_id: 1013 }),
];
