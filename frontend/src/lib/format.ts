/**
 * Formatting helpers. Times are always shown in UTC with an explicit "UTC"
 * label: SOC analysts work across time zones, and the server and the browser
 * must render the same text (otherwise React reports a hydration mismatch).
 */

const dateTime = new Intl.DateTimeFormat("en-GB", {
  timeZone: "UTC",
  day: "2-digit",
  month: "short",
  hour: "2-digit",
  minute: "2-digit",
  hour12: false,
});

export function formatDateTime(iso: string): string {
  return `${dateTime.format(new Date(iso))} UTC`;
}

/** "3h ago", measured from `asOf` (the moment the data was read), not from now. */
export function formatAge(iso: string, asOf: string): string {
  const seconds = Math.max(0, Math.round((Date.parse(asOf) - Date.parse(iso)) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

export function formatPercent(fraction: number): string {
  return `${Math.round(fraction * 100)}%`;
}

const LABELS: Record<string, string> = {
  detections: "Detection rule",
  triaged: "Triaged",
  investigating: "Investigating",
  contained: "Contained",
  resolved: "Resolved",
  open: "Open",
  anomaly_model: "Anomaly model",
  threat_intel: "Threat intel",
  closed: "Closed",
  new: "New",
};

/** Human label for an enum value, e.g. "anomaly_model" -> "Anomaly model". */
export function labelFor(value: string): string {
  if (LABELS[value]) return LABELS[value];
  const spaced = value.replace(/_/g, " ");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}
