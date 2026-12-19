/**
 * Mock case files, approvals and audit log, recorded from the backend after
 * two engine investigations that filed cases, with one approval decided.
 * Times were moved into the lab week and investigation ids mapped to the
 * mock investigations.
 */

import type { Approval, AuditEvent, CaseFile } from "../types";
import fixture from "./fixtures/cases.json";

const data = fixture as unknown as { cases: CaseFile[]; approvals: Approval[]; audit: AuditEvent[] };

export const MOCK_CASES = data.cases;
export const MOCK_APPROVALS = data.approvals;
export const MOCK_AUDIT = data.audit;
