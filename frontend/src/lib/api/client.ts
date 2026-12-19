/**
 * The one interface every screen uses to read SentinelX data.
 *
 * Two implementations exist: the mock API (synthetic data in memory) and, from
 * a later milestone, an HTTP client for the FastAPI backend. Screens import
 * `getApi()` and never a specific implementation, so swapping the data source
 * is a configuration change, not a rewrite.
 */

import type { Alert, AlertListResponse, AlertQuery } from "./types";

export interface SentinelApi {
  listAlerts(query?: AlertQuery): Promise<AlertListResponse>;
  getAlert(id: string): Promise<Alert | null>;
}
