import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

// The Gmail logic of the browser extension (extension/gmail_core.js), loaded as the extension loads it.
const source = readFileSync(resolve(__dirname, '../../../extension/gmail_core.js'), 'utf-8');
const core = new Function(`${source}; return { safeshieldGmailKey, safeshieldOriginalUrl, safeshieldRawFromOriginal, safeshieldEmailFromScreen, safeshieldCard };`)();
const parse = (html: string) => new DOMParser().parseFromString(html, 'text/html');

describe('gmail extension', () => {
  it("finds Gmail's account key in its page data or in a link", () => {
    expect(core.safeshieldGmailKey('var GLOBALS=[null,null,1,"a","b",2,"c","d",null,"1a2b3c4d5e",x];')).toBe('1a2b3c4d5e');
    expect(core.safeshieldGmailKey('<a href="?ik=0f9e8d7c6b&view=pt&search=all">')).toBe('0f9e8d7c6b');
    expect(core.safeshieldGmailKey('<p>nothing here</p>')).toBeNull();
  });

  it("builds the address of a message's original for the right account", () => {
    const location = { origin: 'https://mail.google.com', pathname: '/mail/u/1/' } as Location;
    expect(core.safeshieldOriginalUrl(location, 'abc1234567', '#msg-f:1795')).toBe('https://mail.google.com/mail/u/1/?ik=abc1234567&view=om&permmsgid=msg-f%3A1795');
  });

  it('reads the raw email from the Show original page, and nothing else', () => {
    const raw = 'Delivered-To: you@mail.example\nAuthentication-Results: mx; dmarc=pass header.from=shop.example\nFrom: Shop <news@shop.example>\nSubject: Hi\n\nBody';
    const escaped = raw.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); // as Gmail writes it
    expect(core.safeshieldRawFromOriginal(`<html><body><pre id="raw_message_text">${escaped}</pre></body></html>`, parse)).toBe(raw);
    expect(core.safeshieldRawFromOriginal('<html><body><p>Sign in to continue</p></body></html>', parse)).toBeNull();
  });

  it('builds an email from the screen when the original is unavailable', () => {
    const built = core.safeshieldEmailFromScreen({ fromName: 'RBI <Alerts>', fromAddress: 'kyc@rbi-kyc.example', subject: 'KYC\nnow', body: 'Update today', links: ['https://rbi-kyc.example/x'] });
    expect(built).toBe('From: RBI Alerts <kyc@rbi-kyc.example>\nSubject: KYC now\n\nUpdate today\n\n<https://rbi-kyc.example/x>');
  });

  it('shows three classes, the score, the level and the sender first among the reasons', () => {
    const card = core.safeshieldCard({
      case_id: 'c1', classification: 'inconclusive', overall_risk: 'inconclusive',
      final_assessment: { classification: 'inconclusive', risk_level: 'inconclusive', risk_score: 0.42, explanation: 'x' },
      sender_check: { status: 'impersonation', why: 'Imitates RBI.', authenticated: false },
      scam_analysis: { signs: [{ strength: 'strong', why: 'Asks for an OTP.' }] },
      safety_recommendations: [{ action: "Don't reply." }],
    });
    expect(card).toMatchObject({ title: 'Suspicious', tone: 'caution', score: 42, level: 'Medium risk', action: "Don't reply.", caseId: 'c1' });
    expect(card.reasons).toEqual(['Imitates RBI.', 'Asks for an OTP.']);
  });
});
