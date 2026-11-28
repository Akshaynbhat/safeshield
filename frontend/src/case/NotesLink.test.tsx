import { describe, expect, it } from 'vitest';
import type { AnalysisResponse } from '../types';
import { keyReasons } from './ResultSheet';

// A klipit.in note, 29 November 2026: the address is only an ID, so the note decides.
function notesReport(noteRead: boolean, aiSetAside: boolean): AnalysisResponse {
  return {
    case_id: 'n1', created_at: '2026-11-29T10:00:00Z', overall_risk: 'inconclusive', classification: 'inconclusive', summary: '',
    modules: {}, claims: [], uncertainties: [], recommended_actions: [], is_replay: false,
    link_analysis: {
      assessment: 'none_found', requested_host: 'klipit.in', host_kind: 'user_content', host_operator: 'klipit.in', address_unjudgeable: true,
      notes_site: true, note_read: noteRead, signs: [], limitations: [],
    },
    unified_risk: { level: 'inconclusive', components: [] },
    contextual_analysis: { is_language_model: true, verdict: 'suspicious', verdict_confidence: 0.9, verdict_reason: 'A bare link with no context is a common tactic.' },
    final_assessment: {
      classification: 'inconclusive', risk_level: 'inconclusive', explanation: 'Inconclusive.',
      steps: aiSetAside ? [{ stage: 'Contextual AI', outcome: 'm read it as suspicious. The level stays: a link sent on its own is raised only when a link check finds a warning sign, and none did.', changed_level: false }] : [],
    },
  } as unknown as AnalysisResponse;
}

describe('notes links', () => {
  it("says the note couldn't be read and what to do, not that it is a short link", () => {
    const reasons = keyReasons(notesReport(false, true));
    expect(reasons.some(item => item.includes('opens a note on klipit.in') && item.includes("Paste the note's text"))).toBe(true);
    expect(reasons.some(item => item.includes('short link'))).toBe(false);
  });

  it("doesn't give the AI's set-aside 'bare link' remark as a reason", () => {
    expect(keyReasons(notesReport(false, true)).some(item => item.includes('bare link'))).toBe(false);
  });

  it('says the note was read when it was', () => {
    expect(keyReasons(notesReport(true, false)).some(item => item.includes('The note was read and checked like a message'))).toBe(true);
  });
});
