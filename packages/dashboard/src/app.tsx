import { ApiError, type Identity } from '@depcheck/sdk/client';
import { useQuery } from '@tanstack/react-query';
import { lazy, Suspense, useState } from 'react';
import { Link, Route, Switch, useLocation } from 'wouter';
import { api, IdentityContext, messageOf, queries } from './api.js';
import { ComparePage } from './pages/compare.js';
import { HomePage } from './pages/home.js';
import { InventoryPage } from './pages/inventory.js';
import { PolicyPage } from './pages/policy.js';
import { ProjectsPage } from './pages/projects.js';
import { SettingsPage } from './pages/settings.js';
import { Failure, useAction } from './ui.js';

const ProjectPage = lazy(() => import('./pages/project.js'));

const NAV = [
  ['/', 'Overview'],
  ['/projects', 'Projects'],
  ['/inventory', 'Inventory'],
  ['/compare', 'Compare'],
  ['/policy', 'Policy'],
  ['/settings', 'Settings'],
] as const;

export function App() {
  const me = useQuery({ queryKey: ['me'], queryFn: () => api.identity() });
  if (me.isPending) return null;
  if (me.error instanceof ApiError && me.error.status === 401) return <Login />;
  if (!me.data)
    return (
      <main>
        <Failure error={me.error} />
      </main>
    );
  return (
    <IdentityContext value={me.data}>
      <Header identity={me.data} />
      <main>
        <Suspense fallback={<p className="empty">Loading…</p>}>
          <Switch>
            <Route path="/" component={HomePage} />
            <Route path="/projects" component={ProjectsPage} />
            <Route path="/projects/:id/:tab?">
              {({ id, tab }) => <ProjectPage key={id} id={id} tab={tab ?? 'overview'} />}
            </Route>
            <Route path="/inventory" component={InventoryPage} />
            <Route path="/compare" component={ComparePage} />
            <Route path="/policy">
              <PolicyPage />
            </Route>
            <Route path="/settings" component={SettingsPage} />
            <Route>
              <p className="empty">This page does not exist.</p>
            </Route>
          </Switch>
        </Suspense>
      </main>
    </IdentityContext>
  );
}

function Header({ identity }: { identity: Identity }) {
  const [location] = useLocation();
  const leave = async () => {
    await api.session.delete().catch(() => {});
    queries.clear();
    location === '/' ? window.location.reload() : window.location.assign('/');
  };
  return (
    <div className="topbar">
      <div>
        <Link href="/" className="brand">
          <img src="/icon.svg" alt="" /> DepCheck
        </Link>
        <nav aria-label="Main">
          {NAV.filter(([path]) => path !== '/settings' || identity.role === 'admin').map(
            ([path, label]) => (
              <Link
                key={path}
                href={path}
                aria-current={
                  (path === '/' ? location === path : location.startsWith(path))
                    ? 'page'
                    : undefined
                }
              >
                {label}
              </Link>
            ),
          )}
        </nav>
        <div className="row account">
          <span className="muted">{identity.organization.name}</span>
          <button type="button" className="link" onClick={leave}>
            Sign out
          </button>
        </div>
      </div>
    </div>
  );
}

function Login() {
  const [token, setToken] = useState('');
  const { busy, error, run } = useAction();
  return (
    <div className="login">
      <form
        className="panel"
        onSubmit={(e) => {
          e.preventDefault();
          run(async () => queries.setQueryData(['me'], await api.session.create(token.trim())));
        }}
      >
        <h1 className="brand">
          <img src="/icon.svg" alt="" /> DepCheck
        </h1>
        <label className="field">
          <span>API token</span>
          <input
            type="password"
            autoComplete="current-password"
            required
            value={token}
            onChange={(e) => setToken(e.target.value)}
          />
        </label>
        {error ? <p role="alert">{messageOf(error)}</p> : null}
        <button type="submit" className="button primary" disabled={busy}>
          Sign in
        </button>
        <p className="muted small">
          The server prints an admin token on its first start. Admins create more under Settings.
        </p>
      </form>
    </div>
  );
}
