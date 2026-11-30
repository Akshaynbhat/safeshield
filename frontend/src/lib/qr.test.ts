import { describe, expect, it } from 'vitest';
import { readQrPixels, sortQr } from './qr';

describe('QR codes', () => {
  it('puts a UPI request, a link and plain text in the right box', () => {
    expect(sortQr(' upi://pay?pa=ravi@okaxis&am=10 ')).toEqual({ kind: 'upi', content: 'upi://pay?pa=ravi@okaxis&am=10' });
    expect(sortQr('https://pay-refund.example/kyc')).toEqual({ kind: 'link', content: 'https://pay-refund.example/kyc' });
    expect(sortQr('WIFI:S:home;T:WPA;P:secret;;').kind).toBe('text');
    expect(sortQr('https://a.example and more words').kind).toBe('text');
  });

  it('finds nothing in a blank picture', () => {
    const width = 64;
    const height = 64;
    expect(readQrPixels(new Uint8ClampedArray(width * height * 4).fill(255), width, height)).toBeNull();
  });
});
