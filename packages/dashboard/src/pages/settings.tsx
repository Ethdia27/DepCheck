import type { Role, WebhookEvent } from '@depcheck/sdk/client';
import { useQuery } from '@tanstack/react-query';
import { useContext, useState } from 'react';
import { ago, api, date, dateTime, IdentityContext, queries, useRole } from '../api.js';
import { DataTable, Load, Panel, useAction } from '../ui.js';

export function SettingsPage() {
  if (!useRole('admin')) return <p className="empty">Settings need a token with the admin role.</p>;
  return (
    <>
      <div className="heading">
        <h1>Settings</h1>
      </div>
      <div className="stack">
        <Tokens />
        <Webhooks />
        <p className="muted">
          The REST API is described at <a href="/api/v1/openapi.json">/api/v1/openapi.json</a>.
        </p>
      </div>
    </>
  );
}

function Secret({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="notice">
      {label} It is not shown again.
      <div className="row">
        <code>{value}</code>
        <button
          type="button"
          className="button"
          onClick={() => navigator.clipboard.writeText(value).then(() => setCopied(true))}
        >
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
    </div>
  );
}

function Tokens() {
  const tokens = useQuery({ queryKey: ['tokens'], queryFn: () => api.tokens.list() });
  const own = useContext(IdentityContext)?.token.id;
  const [name, setName] = useState('');
  const [role, setRole] = useState<Role>('writer');
  const [days, setDays] = useState('90');
  const [created, setCreated] = useState<string | null>(null);
  const { busy, failure, run } = useAction();
  const refresh = () => queries.invalidateQueries({ queryKey: ['tokens'] });
  return (
    <Panel title="API tokens" flush>
      <div style={{ padding: '0 16px 16px' }} className="stack">
        <form
          className="row"
          style={{ alignItems: 'flex-end' }}
          onSubmit={(e) => {
            e.preventDefault();
            run(async () => {
              const token = await api.tokens.create({
                name,
                role,
                ...(days
                  ? { expiresAt: new Date(Date.now() + Number(days) * 86_400_000).toISOString() }
                  : {}),
              });
              setCreated(token.token);
              setName('');
              await refresh();
            });
          }}
        >
          <label className="field">
            <span>Name</span>
            <input
              required
              maxLength={100}
              value={name}
              placeholder="e.g. CI of shop"
              onChange={(e) => setName(e.target.value)}
            />
          </label>
          <label className="field">
            <span>Role</span>
            <select value={role} onChange={(e) => setRole(e.target.value as Role)}>
              <option value="reader">Reader: view results</option>
              <option value="writer">Writer: submit scans</option>
              <option value="admin">Admin: everything</option>
            </select>
          </label>
          <label className="field">
            <span>Expires</span>
            <select value={days} onChange={(e) => setDays(e.target.value)}>
              <option value="30">in 30 days</option>
              <option value="90">in 90 days</option>
              <option value="365">in a year</option>
              <option value="">never</option>
            </select>
          </label>
          <button type="submit" className="button primary" disabled={busy}>
            Create token
          </button>
        </form>
        {failure}
        {created && <Secret label="Copy the new token now." value={created} />}
      </div>
      <Load query={tokens}>
        {({ items }) => (
          <DataTable
            rows={items}
            rowKey={(t) => t.id}
            columns={[
              {
                title: 'Name',
                render: (t) => (
                  <>
                    {t.name} {t.id === own && <span className="tag">this session</span>}
                  </>
                ),
              },
              { title: 'Role', fit: true, render: (t) => t.role },
              { title: 'Created', fit: true, render: (t) => date(t.createdAt) },
              {
                title: 'Last used',
                fit: true,
                render: (t) => (t.lastUsedAt ? ago(t.lastUsedAt) : 'never'),
              },
              {
                title: 'Expires',
                fit: true,
                render: (t) => (t.expiresAt ? date(t.expiresAt) : 'never'),
              },
              {
                title: '',
                fit: true,
                render: (t) =>
                  t.id !== own && (
                    <button
                      type="button"
                      className="button danger"
                      disabled={busy}
                      onClick={() =>
                        window.confirm(`Revoke “${t.name}”? Whatever uses it stops working.`) &&
                        run(async () => {
                          await api.tokens.revoke(t.id);
                          await refresh();
                        })
                      }
                    >
                      Revoke
                    </button>
                  ),
              },
            ]}
          />
        )}
      </Load>
    </Panel>
  );
}

const EVENTS: Record<WebhookEvent, string> = {
  'scan.completed': 'A scan has finished',
  'policy.failed': 'A policy check failed',
  'vulnerability.new': 'A project got new advisories',
};

function Webhooks() {
  const hooks = useQuery({ queryKey: ['webhooks'], queryFn: () => api.webhooks.list() });
  const [url, setUrl] = useState('');
  const [events, setEvents] = useState<WebhookEvent[]>(['policy.failed', 'vulnerability.new']);
  const [secret, setSecret] = useState<string | null>(null);
  const [shown, setShown] = useState<string | null>(null);
  const { busy, failure, run } = useAction();
  const refresh = () => queries.invalidateQueries({ queryKey: ['webhooks'] });
  return (
    <Panel title="Webhooks" flush>
      <div style={{ padding: '0 16px 16px' }} className="stack">
        <form
          className="stack"
          style={{ gap: 12 }}
          onSubmit={(e) => {
            e.preventDefault();
            run(async () => {
              setSecret((await api.webhooks.create(url, events)).secret);
              setUrl('');
              await refresh();
            });
          }}
        >
          <label className="field" style={{ maxWidth: 520 }}>
            <span>URL</span>
            <input
              type="url"
              required
              value={url}
              placeholder="https://example.com/hooks/depcheck"
              onChange={(e) => setUrl(e.target.value)}
            />
          </label>
          <div className="row">
            {(Object.keys(EVENTS) as WebhookEvent[]).map((e) => (
              <label key={e} className="check">
                <input
                  type="checkbox"
                  checked={events.includes(e)}
                  onChange={(c) =>
                    setEvents(c.target.checked ? [...events, e] : events.filter((x) => x !== e))
                  }
                />{' '}
                {EVENTS[e]}
              </label>
            ))}
          </div>
          <div>
            <button type="submit" className="button primary" disabled={busy || events.length === 0}>
              Add webhook
            </button>
          </div>
        </form>
        {failure}
        {secret && <Secret label="Verify deliveries with this signing secret." value={secret} />}
      </div>
      <Load query={hooks}>
        {({ items }) => (
          <DataTable
            rows={items}
            rowKey={(h) => h.id}
            empty="No webhooks."
            columns={[
              { title: 'URL', render: (h) => h.url },
              { title: 'Events', render: (h) => h.events.map((e) => EVENTS[e]).join(', ') },
              {
                title: '',
                fit: true,
                render: (h) => (
                  <span className="row" style={{ flexWrap: 'nowrap' }}>
                    <button
                      type="button"
                      className="button"
                      onClick={() => setShown(shown === h.id ? null : h.id)}
                    >
                      Deliveries
                    </button>
                    <button
                      type="button"
                      className="button danger"
                      disabled={busy}
                      onClick={() =>
                        window.confirm(`Delete the webhook to ${h.url}?`) &&
                        run(async () => {
                          await api.webhooks.delete(h.id);
                          await refresh();
                        })
                      }
                    >
                      Delete
                    </button>
                  </span>
                ),
              },
            ]}
          />
        )}
      </Load>
      {shown && <Deliveries id={shown} />}
    </Panel>
  );
}

function Deliveries({ id }: { id: string }) {
  const deliveries = useQuery({
    queryKey: ['deliveries', id],
    queryFn: () => api.webhooks.deliveries(id),
    refetchInterval: 10_000,
  });
  return (
    <Load query={deliveries}>
      {({ items }) => (
        <DataTable
          rows={items}
          rowKey={(d) => d.id}
          empty="Nothing has been sent yet."
          columns={[
            { title: 'Time', fit: true, render: (d) => dateTime(d.createdAt) },
            { title: 'Event', fit: true, render: (d) => d.event },
            { title: 'Status', fit: true, render: (d) => d.status },
            {
              title: 'Attempts',
              fit: true,
              render: (d) => <span className="num">{d.attempts}</span>,
            },
            { title: 'Response', render: (d) => d.error ?? d.responseStatus ?? '–' },
          ]}
        />
      )}
    </Load>
  );
}
