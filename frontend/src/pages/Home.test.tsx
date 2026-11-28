import { cleanup, fireEvent, render, screen } from '@testing-library/react';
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
