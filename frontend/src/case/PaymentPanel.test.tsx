import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import type { AnalysisResponse, PaymentRequest } from '../types';
import { describePayment, PaymentPanel } from './AnalysisPanels';

afterEach(() => cleanup());

const base = { case_id: 'c1', created_at: '2026-11-29T10:00:00Z', overall_risk: 'inconclusive', summary: '', modules: {}, claims: [], uncertainties: [], recommended_actions: [], is_replay: false } as unknown as AnalysisResponse;
const request = (item: Partial<PaymentRequest>): PaymentRequest => ({ kind: 'pay_link', merchant: false, signed: false, notes: [], ...item });
const withRequests = (items: PaymentRequest[]) => ({ ...base, scam_analysis: { assessment: 'warning_signs_found', signs: [], limitations: [], payment_requests: items } }) as AnalysisResponse;

describe('Payment requests', () => {
  it('shows nothing when the message holds no request', () => {
    const { container } = render(<PaymentPanel report={withRequests([])} />);
    expect(container.textContent).toBe('');
  });

  it('says what paying sends, and to whom, with the name as the request gives it', () => {
    render(<PaymentPanel report={withRequests([request({ payee_id: '9876543210@ybl', payee_name: 'SBI <b>Refund</b>', amount: '4999', personal: true })])} />);
    expect(screen.getByText(/Paying this sends ₹4999 to 9876543210@ybl, which calls itself “SBI <b>Refund<\/b>” \(a personal ID\)/)).toBeTruthy();
    expect(screen.getByText(/bank-registered name/)).toBeTruthy();
  });

  it('says a collect request sends money out, and shows notes as text', () => {
    render(<PaymentPanel report={withRequests([request({ kind: 'collect_link', payee_id: 'ravi@oddhandle', amount: '2000', notes: ["The UPI ID's handle isn't one of the main apps' or banks'."] })])} />);
    expect(screen.getByText(/approving it sends ₹2000 from your account to ravi@oddhandle/)).toBeTruthy();
    expect(screen.getByText(/handle isn't one of the main apps/)).toBeTruthy();
  });

  it('describes each kind', () => {
    expect(describePayment(request({ kind: 'collect_notice', amount: '500' }))).toMatch(/A money request for ₹500/);
    expect(describePayment(request({ kind: 'mandate_link', payee_id: 'gym@okaxis', merchant: true }))).toMatch(/standing payment .*\(a merchant\).*an amount not given/);
    expect(describePayment(request({ kind: 'upi_id', payee_id: 'ravi.k@okaxis' }))).toBe('A UPI ID to pay: ravi.k@okaxis.');
  });
});
