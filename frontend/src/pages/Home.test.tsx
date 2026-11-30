import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../api.js';
import Home from './Home';

const { readQrImage } = vi.hoisted(() => ({ readQrImage: vi.fn() }));
vi.mock('../lib/qr', () => ({ readQrImage }));

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

describe('check page tiles', () => {
  it('takes you to the right box for what you picked', () => {
    vi.spyOn(api, 'getReplayScenarios').mockResolvedValue({ scenarios: [] });
    vi.spyOn(api, 'getHistory').mockResolvedValue({ cases: [] } as never);
    render(<Home />);
    fireEvent.click(screen.getByRole('button', { name: /Emails/ }));
    expect(screen.getByRole('button', { name: /Emails/ }).getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByText('Email text')).toBeTruthy();
    expect(document.activeElement?.id).toBe('intake-text');
    fireEvent.click(screen.getByRole('button', { name: /Links/ }));
    expect(document.activeElement?.id).toBe('intake-link');
    expect(screen.getByText('Paste it here')).toBeTruthy();
  });
});

describe('each tile asks only for what it needs', () => {
  const show = () => {
    vi.spyOn(api, 'getReplayScenarios').mockResolvedValue({ scenarios: [] });
    vi.spyOn(api, 'getHistory').mockResolvedValue({ cases: [] } as never);
    return render(<Home />);
  };

  it('shows no Link box until Links is picked', () => {
    show();
    expect(screen.queryByRole('textbox', { name: /^Link/ })).toBeNull();
    for (const tile of [/SMS/, /Emails/, /Payment/]) {
      fireEvent.click(screen.getByRole('button', { name: tile }));
      expect(screen.queryByRole('textbox', { name: /^Link/ })).toBeNull();
      expect(screen.queryByText(/HTML source/)).toBeNull();
    }
  });

  it('shows only the link for Links, and a file drop only where a file fits', () => {
    const { container } = show();
    fireEvent.click(screen.getByRole('button', { name: /SMS/ }));
    expect(container.querySelector('input[type=file]')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /Links/ }));
    expect(screen.queryByRole('textbox', { name: /message|email/i })).toBeNull();
    expect(screen.getByRole('textbox', { name: /^Link/ })).toBeTruthy();
    expect(screen.getByText(/saved web page/)).toBeTruthy();
  });

  it('sends a bare link typed in the message box as a link', async () => {
    show();
    const analyze = vi.spyOn(api, 'analyze').mockReturnValue(new Promise(() => undefined) as never);
    fireEvent.change(screen.getByRole('textbox', { name: /Message or email text/ }), { target: { value: 'parcel-fee.example/pay' } });
    fireEvent.click(screen.getByRole('button', { name: 'Check it' }));
    await waitFor(() => expect(analyze).toHaveBeenCalledTimes(1));
    expect(analyze.mock.calls[0][0]).toMatchObject({ text: '', url: 'parcel-fee.example/pay' });
  });

  it("doesn't send a link typed before switching to another tile", async () => {
    show();
    const analyze = vi.spyOn(api, 'analyze').mockReturnValue(new Promise(() => undefined) as never);
    fireEvent.click(screen.getByRole('button', { name: /Links/ }));
    fireEvent.change(screen.getByRole('textbox', { name: /^Link/ }), { target: { value: 'https://old.example/x' } });
    fireEvent.click(screen.getByRole('button', { name: /SMS/ }));
    fireEvent.change(screen.getByRole('textbox', { name: /SMS or WhatsApp/ }), { target: { value: 'Share the OTP to keep your account open.' } });
    fireEvent.click(screen.getByRole('button', { name: 'Check it' }));
    await waitFor(() => expect(analyze).toHaveBeenCalledTimes(1));
    expect(analyze.mock.calls[0][0]).toMatchObject({ url: '', html: '' });
  });
});

describe('check page', () => {
  const setup = () => {
    vi.spyOn(api, 'getReplayScenarios').mockResolvedValue({ scenarios: [] });
    vi.spyOn(api, 'getHistory').mockResolvedValue({ cases: [] } as never);
    return vi.spyOn(api, 'analyze').mockReturnValue(new Promise(() => undefined) as never);
  };

  it('has no opt-in box for outside checks', () => {
    setup();
    render(<Home />);
    expect(screen.queryByText(/Also check the live link/)).toBeNull();
  });

  it('waits for the button after a paste, then checks public sources only when there is a link', async () => {
    const analyze = setup();
    render(<Home />);
    const box = screen.getByRole('textbox', { name: /Message or email text/ });
    fireEvent.change(box, { target: { value: 'Your parcel is held. Pay the fee at https://parcel-fee.example/pay' } });
    fireEvent.paste(box);
    await new Promise(resolve => setTimeout(resolve, 1200));
    expect(analyze).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Check it' }));
    await waitFor(() => expect(analyze).toHaveBeenCalledTimes(1));
    expect(analyze.mock.calls[0][0]).toMatchObject({ searchWeb: true });
  });

  it('keeps text with no link on the server', async () => {
    const analyze = setup();
    render(<Home />);
    const box = screen.getByRole('textbox', { name: /Message or email text/ });
    fireEvent.change(box, { target: { value: 'Share the OTP to stop your account being blocked today.' } });
    fireEvent.click(screen.getByRole('button', { name: 'Check it' }));
    await waitFor(() => expect(analyze).toHaveBeenCalledTimes(1));
    expect(analyze.mock.calls[0][0]).toMatchObject({ searchWeb: false });
  });

  it('reads a picture for a QR code and says so plainly when there is none, instead of pretending to check it', async () => {
    const analyze = setup();
    readQrImage.mockResolvedValueOnce(null);
    const { container } = render(<Home />);
    const input = container.querySelector('input[type=file]') as HTMLInputElement;
    fireEvent.change(input, { target: { files: [new File(['x'], 'screenshot.png', { type: 'image/png' })] } });
    expect(await screen.findByText(/No QR code could be read in screenshot.png/)).toBeTruthy();
    expect(analyze).not.toHaveBeenCalled();
  });

  it('puts a UPI QR code into the payment box to be checked, without paying or checking it on its own', async () => {
    const analyze = setup();
    readQrImage.mockResolvedValueOnce({ kind: 'upi', content: 'upi://pay?pa=sbi.refund@ybl&am=4999' });
    const { container } = render(<Home />);
    const input = container.querySelector('input[type=file]') as HTMLInputElement;
    fireEvent.change(input, { target: { files: [new File(['x'], 'qr.png', { type: 'image/png' })] } });
    expect(await screen.findByText(/QR code read: a UPI payment request/)).toBeTruthy();
    expect((screen.getByRole('textbox', { name: /Payment request/ }) as HTMLTextAreaElement).value).toBe('upi://pay?pa=sbi.refund@ybl&am=4999');
    expect(analyze).not.toHaveBeenCalled();
  });
});
