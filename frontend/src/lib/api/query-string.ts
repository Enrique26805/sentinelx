import type { AlertQuery, IncidentQuery } from "./types";

function toSearch(params: URLSearchParams, extra: Record<string, string | undefined>) {
  for (const [key, value] of Object.entries(extra)) if (value) params.set(key, value);
  const text = params.toString();
  return text ? `?${text}` : "";
}

/**
 * Turn an AlertQuery back into a URL query string, leaving out defaults so
 * URLs stay short and shareable ("/alerts?severity=critical,high").
 */
export function alertQueryToSearch(query: AlertQuery, extra: Record<string, string | undefined> = {}) {
  const params = new URLSearchParams();
  if (query.severity?.length) params.set("severity", query.severity.join(","));
  if (query.status?.length) params.set("status", query.status.join(","));
  if (query.source?.length) params.set("source", query.source.join(","));
  if (query.search?.trim()) params.set("q", query.search.trim());
  if (query.sort && query.sort !== "severity") params.set("sort", query.sort);
  return toSearch(params, extra);
}

export function incidentQueryToSearch(query: IncidentQuery) {
  const params = new URLSearchParams();
  if (query.status?.length) params.set("status", query.status.join(","));
  if (query.severity?.length) params.set("severity", query.severity.join(","));
  return toSearch(params, {});
}
