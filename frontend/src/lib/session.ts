import type { AnalysisResponse } from '../types';

// A fresh result is kept in this tab, so that opening it doesn't fetch it again.
const fresh = new Map<string, AnalysisResponse>();

export function rememberResult(result: AnalysisResponse): void {
  fresh.set(result.case_id, result);
}

export function freshResult(caseId: string): AnalysisResponse | undefined {
  return fresh.get(caseId);
}
