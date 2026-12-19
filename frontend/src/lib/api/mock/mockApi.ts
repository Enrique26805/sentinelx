import type { SentinelApi } from "../client";
import { countBySeverity, countByStatus, filterAlerts, sortAlerts } from "../filters";
import type { AlertQuery } from "../types";
import { MOCK_ALERTS, MOCK_AS_OF } from "./alerts";

/** Copy data on the way out, so a screen can never change the mock "database". */
const clone = <T>(value: T): T => structuredClone(value);

export const mockApi: SentinelApi = {
  async listAlerts(query: AlertQuery = {}) {
    const items = sortAlerts(filterAlerts(MOCK_ALERTS, query), query.sort);
    return clone({
      items,
      total: items.length,
      openBySeverity: countBySeverity(MOCK_ALERTS.filter((a) => a.status !== "closed")),
      countsByStatus: countByStatus(MOCK_ALERTS),
      asOf: MOCK_AS_OF,
    });
  },

  async getAlert(id: string) {
    const alert = MOCK_ALERTS.find((a) => a.id === id);
    return alert ? clone(alert) : null;
  },
};
