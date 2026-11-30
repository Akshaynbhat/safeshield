import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { AnalysisResponse } from '../types';
import ListenButton, { spokenSummary } from './ListenButton';
import ScamStory, { scamStory } from './ScamStory';

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

const base = { case_id: 'c1', created_at: '2026-12-01T10:00:00Z', overall_risk: 'high', summary: '', modules: {}, claims: [], uncertainties: [], recommended_actions: [], is_replay: false } as unknown as AnalysisResponse;
type Sign = { sign: string; category: string; strength?: string; why?: string; quote: string };
const withSigns = (signs: Sign[]) => ({
  ...base,
  scam_analysis: { assessment: signs.length ? 'warning_signs_found' : 'none_found', limitations: [], signs: signs.map(sign => ({ strength: 'strong', why: `Why ${sign.sign}.`, ...sign })) },
}) as AnalysisResponse;

const KYC = withSigns([
  { sign: 'account_threat', category: 'impersonation', quote: 'account will be blocked today' },
  { sign: 'credential_request', category: 'credential_request', quote: 'share the OTP' },
]);

describe('How this kind of scam usually goes', () => {
  it('is not shown when no warning sign was found, so a clean message is never turned into a scam story', () => {
    expect(scamStory(withSigns([]))).toBeNull();
    expect(scamStory(base)).toBeNull();
    const { container } = render(<ScamStory report={withSigns([])} />);
    expect(container.textContent).toBe('');
  });

  it('picks the most telling kind of scam and marks the steps this message was seen doing', () => {
    const story = scamStory(KYC)!;
    expect(story.name).toBe('an account or OTP scam');
    const seen = Object.fromEntries(story.stages.map(stage => [stage.id, stage.seen.map(item => item.quote)]));
    expect(seen).toEqual({ hook: [], pressure: ['account will be blocked today'], ask: ['share the OTP'], loss: [] });
  });

  it('places signs it has no step for by their category', () => {
    const story = scamStory(withSigns([{ sign: 'some_new_payment_sign', category: 'payment_request', quote: 'pay ₹99 to receive' }]))!;
    expect(story.name).toBe('a fake payment request');
    expect(story.stages.find(stage => stage.id === 'ask')!.seen).toHaveLength(1);
  });

  it('says it is a typical pattern, not a prediction, and quotes what was seen', () => {
    render(<ScamStory report={KYC} />);
    expect(screen.getByText(/typical pattern, not a prediction/)).toBeTruthy();
    expect(document.querySelectorAll('.story-step.is-seen')).toHaveLength(2);
    expect(screen.getByText('“share the OTP”')).toBeTruthy();
  });
});

describe('Read it aloud', () => {
  it('says the verdict, the reasons and what to do, and that it is not proof', () => {
    const text = spokenSummary({ ...KYC, safety_recommendations: [{ id: 'a', action: "Don't share the OTP.", because: '', priority: 'urgent' }] } as unknown as AnalysisResponse);
    expect(text).toMatch(/Risk level: high\./);
    expect(text).toMatch(/Why account_threat\./);
    expect(text).toMatch(/What to do: Don't share the OTP\./);
    expect(text).toMatch(/not proof\.$/);
  });

  it('shows no button where the browser cannot speak', () => {
    vi.stubGlobal('speechSynthesis', undefined);
    const { container } = render(<ListenButton report={KYC} />);
    expect(container.textContent).toBe('');
  });
});
