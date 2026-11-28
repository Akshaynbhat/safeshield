import { cleanup, render, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from './api.js';
import App from './App';

afterEach(() => { cleanup(); vi.restoreAllMocks(); window.location.hash = ''; });

const signIn = (isAdmin: boolean) => {
  vi.spyOn(api, 'health').mockResolvedValue({} as never);
  vi.spyOn(api, 'getAccount').mockResolvedValue({ email: 'someone@mail.example', auth_required: false, signup_enabled: true, is_admin: isAdmin });
  vi.spyOn(api, 'getReplayScenarios').mockResolvedValue({ scenarios: [] });
  vi.spyOn(api, 'getHistory').mockResolvedValue({ cases: [] } as never);
};
const menu = () => within(screen.getByRole('navigation', { name: 'Main' })).getAllByRole('link').map(link => link.textContent);

describe('main menu', () => {
  it('shows a normal user only what they need', async () => {
    signIn(false);
    render(<App />);
    await screen.findByRole('link', { name: 'My results' });
    expect(menu()).toEqual(['Check', 'My results', 'Account']);
  });

  it('shows an administrator the admin pages too', async () => {
    signIn(true);
    render(<App />);
    await screen.findByRole('link', { name: 'Admin' });
    expect(menu()).toEqual(['Check', 'Overview', 'Cases', 'Limits', 'My results', 'Admin', 'Account']);
  });

  it('turns a normal user away from an admin page opened by its address', async () => {
    signIn(false);
    window.location.hash = '#/admin';
    render(<App />);
    expect(await screen.findByText('This page is only for administrators.', { exact: false })).toBeTruthy();
  });
});
