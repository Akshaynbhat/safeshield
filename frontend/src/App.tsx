import { useEffect, useState } from 'react';
import { api, API_BASE_URL } from './api.js';
import CaseFile from './case/CaseFile';
import { useRoute } from './lib/route';
import type { AccountState } from './types';
import Account from './pages/Account';
import Cases from './pages/Cases';
import Home from './pages/Home';
import Limits from './pages/Limits';
import Overview from './pages/Overview';
import Admin from './pages/Admin';
import MyResults from './pages/MyResults';
import ErrorBoundary from './ui/ErrorBoundary';

const NAV: [string, string, string][] = [
  ['home', '#/', 'Check'],
];
// Pages for administrators and judges: every case, the overall figures and what the build covers. A normal user gets
// what the problem statement asks for: check something, see their own results, and their account.
const ADMIN_NAV: [string, string, string][] = [
  ['overview', '#/overview', 'Overview'],
  ['cases', '#/cases', 'Cases'],
  ['limits', '#/limits', 'Limits'],
];
const ADMIN_PAGES = new Set(['overview', 'cases', 'limits', 'admin']);

function useApiHealth(): boolean | null {
  const [online, setOnline] = useState<boolean | null>(null);
  useEffect(() => {
    let live = true;
    const check = () => api.health().then(() => live && setOnline(true)).catch(() => live && setOnline(false));
    // Not while the tab is hidden; checked again as soon as it is shown.
    const tick = () => { if (!document.hidden) check(); };
    const shown = () => { if (!document.hidden) check(); };
    check();
    const timer = window.setInterval(tick, 10_000);
    document.addEventListener('visibilitychange', shown);
    return () => { live = false; window.clearInterval(timer); document.removeEventListener('visibilitychange', shown); };
  }, []);
  return online;
}

function AdminOnly({ signedIn }: { signedIn: boolean }) {
  return (
    <div className="page page-narrow">
      <header className="page-head"><h1>For administrators</h1></header>
      <p>This page is only for administrators. {signedIn ? 'Your own checks are in My results.' : 'Sign in to see your own checks.'}</p>
      <p><a className="button button-primary" href="#/">Check a message</a> <a className="button" href={signedIn ? '#/results' : '#/account'}>{signedIn ? 'My results' : 'Sign in'}</a></p>
    </div>
  );
}

export default function App() {
  const route = useRoute();
  const online = useApiHealth();
  const [account, setAccount] = useState<AccountState | null>(null);
  useEffect(() => { api.getAccount().then(setAccount).catch(() => setAccount(null)); }, []);
  const mustSignIn = Boolean(account?.auth_required && !account.email);
  // Until the account has loaded nobody is an administrator, so admin pages wait rather than flash a refusal.
  const adminOnly = ADMIN_PAGES.has(route.page) && !account?.is_admin;
  const caseKey = route.page === 'case' || route.page === 'admin' ? `${route.page}:${route.caseId}` : route.page;

  useEffect(() => { window.scrollTo(0, 0); }, [caseKey]);

  return (
    <>
      <a className="skip" href="#main">Skip to the content</a>
      <header className="topbar no-print">
        <a className="brand" href="#/" aria-label="SafeShield, home">
          <svg viewBox="0 0 32 32" width="26" height="26" aria-hidden="true">
            <path d="M16 3 5 7v8c0 7 4.6 11.6 11 14 6.4-2.4 11-7 11-14V7L16 3Z" fill="currentColor" />
            <path d="m10.5 16 4 4 7-8" stroke="#12355b" strokeWidth="2.6" fill="none" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          SafeShield
        </a>
        <nav aria-label="Main">
          {[...NAV, ...(account?.is_admin ? ADMIN_NAV : [])].map(([page, href, name]) => (
            <a key={page} href={href} aria-current={route.page === page ? 'page' : undefined}>{name}</a>
          ))}
          {account?.email && <a href="#/results" aria-current={route.page === 'results' ? 'page' : undefined}>My results</a>}
          {account?.is_admin && <a href="#/admin" aria-current={route.page === 'admin' ? 'page' : undefined}>Admin</a>}
          <a href="#/account" aria-current={route.page === 'account' ? 'page' : undefined}>{account?.email ? 'Account' : 'Sign in'}</a>
        </nav>
      </header>
      {online === false && (
        <div className="offline no-print" role="alert">
          <strong>The API isn't answering{API_BASE_URL ? ` at ${API_BASE_URL}` : ' on this host'}.</strong> From the repository root, run <code>python -m uvicorn backend.api.app.main:app --port 8010</code>. This page reconnects by itself.
        </div>
      )}
      <main id="main">
        <ErrorBoundary resetKey={window.location.hash}>
          {mustSignIn && <Account account={account} />}
          {!mustSignIn && route.page === 'account' && <Account account={account} />}
          {!mustSignIn && route.page === 'home' && <Home />}
          {!mustSignIn && adminOnly && (account ? <AdminOnly signedIn={Boolean(account.email)} /> : null)}
          {!mustSignIn && !adminOnly && route.page === 'overview' && <Overview />}
          {!mustSignIn && !adminOnly && route.page === 'cases' && <Cases />}
          {!mustSignIn && !adminOnly && route.page === 'limits' && <Limits />}
          {!mustSignIn && route.page === 'case' && <CaseFile key={route.caseId} caseId={route.caseId} tab={route.tab} signedIn={Boolean(account?.email)} />}
          {!mustSignIn && route.page === 'results' && <MyResults signedIn={Boolean(account?.email)} />}
          {!mustSignIn && !adminOnly && route.page === 'admin' && <Admin section={route.section} caseId={route.caseId} isAdmin={Boolean(account?.is_admin)} />}
        </ErrorBoundary>
      </main>
    </>
  );
}
