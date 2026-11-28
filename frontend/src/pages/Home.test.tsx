import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../api.js';
import Home from './Home';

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

  it('turns a picture away with a reason instead of pretending to check it', async () => {
    const analyze = setup();
    const { container } = render(<Home />);
    const input = container.querySelector('input[type=file]') as HTMLInputElement;
    fireEvent.change(input, { target: { files: [new File(['x'], 'screenshot.png', { type: 'image/png' })] } });
    expect(await screen.findByText(/Pictures and screenshots can't be checked yet/)).toBeTruthy();
    expect(analyze).not.toHaveBeenCalled();
  });
});
