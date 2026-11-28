import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { looksLikeEmail } from '../pages/Home';
import type { AnalysisResponse } from '../types';
import { ContentModelPanels } from './AnalysisPanels';

afterEach(() => cleanup());

const base = { case_id: 'c1', created_at: '2026-11-29T10:00:00Z', overall_risk: 'inconclusive', summary: '', modules: {}, claims: [], uncertainties: [], recommended_actions: [], is_replay: false } as unknown as AnalysisResponse;

describe('email and website HTML model panels', () => {
  it('shows nothing when neither model ran', () => {
    const { container } = render(<ContentModelPanels report={base} />);
    expect(container.textContent).toBe('');
  });

  it('shows a reading as shown-not-scored, with what was read and the indicators', () => {
    const report = {
      ...base,
      email_analysis: {
        status: 'complete', prediction: 'phishing', risk_score: 0.97, level: 'high', model_version: 'email-test',
        evidence: ["The model weighs 'verify' as typical of phishing."], indicators: ["Replies go to a different domain from the sender's."],
        uncertainty: ['Reads the message text only.'], subject: '<b>Your account</b>', sender: 'service@secure-pp.example', links: ['http://x.example'],
      },
    } as AnalysisResponse;
    render(<ContentModelPanels report={report} />);
    expect(screen.getByText('Email model')).toBeTruthy();
    expect(screen.getByText(/Shown, not scored/)).toBeTruthy();
    expect(screen.getByText(/Reads as phishing/)).toBeTruthy();
    expect(screen.getByText(/97.0 out of 100/)).toBeTruthy();
    expect(screen.getByText(/Replies go to a different domain/)).toBeTruthy();
    // Text from the email is shown as text, never as markup.
    expect(screen.getByText(/Subject: <b>Your account<\/b>/)).toBeTruthy();
  });

  it('says why a model did not run', () => {
    const report = { ...base, page_analysis: { status: 'unavailable', reason: "The website HTML model isn't on this server.", evidence: [], indicators: [], uncertainty: [], title: '', url: null } } as AnalysisResponse;
    render(<ContentModelPanels report={report} />);
    expect(screen.getByText(/Not checked. The website HTML model isn't on this server./)).toBeTruthy();
    expect(screen.getByText(/Address not given/)).toBeTruthy();
  });
});

describe('looksLikeEmail', () => {
  it('spots an email pasted with its headers and nothing else', () => {
    expect(looksLikeEmail('From: a@b.example\nSubject: hi\n\nbody')).toBe(true);
    expect(looksLikeEmail('Subject: hi\nDate: today\n\nbody')).toBe(true);
    expect(looksLikeEmail('From: me\nhello there')).toBe(false);
    expect(looksLikeEmail('Your OTP is 1234. Do not share it.')).toBe(false);
    // Gmail's "Show original": dozens of delivery headers, with folded lines, before From.
    const delivery = Array.from({ length: 60 }, (_, n) => `Received: by relay${n}.mail.example with SMTP id x${n};\n        Sat, 28 Nov 2026 06:13:06 -0800`).join('\n');
    expect(looksLikeEmail(`Delivered-To: you@mail.example\n${delivery}\nFrom: Bank <alerts@bank.example>\nSubject: Statement\n\nYour statement is ready.`)).toBe(true);
  });
});
