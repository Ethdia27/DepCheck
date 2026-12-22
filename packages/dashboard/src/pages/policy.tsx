import type { HealthCategory, PolicyDocument, PolicyException } from '@depcheck/core';
import { HEALTH_CATEGORIES, PolicyDocumentSchema, SEVERITIES } from '@depcheck/core';
import type { PolicyResponse } from '@depcheck/sdk/client';
import { useQuery } from '@tanstack/react-query';
import { type ReactNode, useState } from 'react';
import { Link } from 'wouter';
import { api, dateTime, queries, useRole } from '../api.js';
import { Load, Panel, SEVERITY, useAction } from '../ui.js';
import { CATEGORY_LABELS, LICENSE_LABELS } from './labels.js';

export const PolicyPage = () => (
  <>
    <div className="heading">
      <h1>Organisation policy</h1>
    </div>
    <PolicyEditor />
  </>
);

export function PolicyEditor({ projectId }: { projectId?: string }) {
  const policy = useQuery({
    queryKey: ['policy', projectId ?? null],
    queryFn: () => api.policy.get(projectId),
  });
  // A new version of the document starts the form afresh.
  return (
    <Load query={policy}>
      {(p) => (
        <Editor
          key={`${p.origin}${p.updatedAt}`}
          current={p}
          {...(projectId ? { projectId } : {})}
        />
      )}
    </Load>
  );
}

type Rules = PolicyDocument['rules'];
type Level = Rules['vulnerabilities']['level'];
const LEVELS: Record<Level, string> = { error: 'Fail', warn: 'Warn', info: 'Note', off: 'Off' };
const RULES: [keyof Rules, string, string][] = [
  ['vulnerabilities', 'Known advisories', 'Published advisories that affect an installed version'],
  ['malicious', 'Malicious packages', 'Listed as malware by an advisory database'],
  ['minimumHealth', 'Minimum health', 'Scores below a threshold'],
  [
    'staleRelease',
    'No recent release',
    'Not proof of a problem: finished packages need few releases',
  ],
  ['unmaintained', 'Unmaintained', 'Archived, or stated to be unmaintained'],
  ['deprecated', 'Deprecated', 'Marked as deprecated by the author'],
  ['yanked', 'Withdrawn releases', 'Removed from the registry index by the author'],
  ['endOfLife', 'End of life', 'Past the published support date'],
  ['outdated', 'Outdated', 'Newer releases exist'],
  ['licenses', 'Licences', 'Categories that need review and lists of your own'],
  ['conflicts', 'Version conflicts', 'Requirements that the installed version does not meet'],
  ['suspiciousReleases', 'Unusual releases', 'Release patterns worth a look'],
  ['installScripts', 'Install scripts', 'Packages that run code during installation'],
  ['nonRegistrySources', 'Other sources', 'Installed from Git, URLs or files'],
];

function Editor({ current, projectId }: { current: PolicyResponse; projectId?: string }) {
  const [draft, setDraft] = useState(current.policy);
  const [saved, setSaved] = useState(false);
  const editable = useRole('admin');
  const { busy, failure, run } = useAction();
  const dirty = JSON.stringify(draft) !== JSON.stringify(current.policy);
  const own = current.origin === (projectId ? 'project' : 'organization');
  const problem = PolicyDocumentSchema.safeParse(draft).error?.issues[0];
  const rule = <K extends keyof Rules>(name: K, change: Partial<Rules[K]>) => {
    setSaved(false);
    setDraft((d) => ({ ...d, rules: { ...d.rules, [name]: { ...d.rules[name], ...change } } }));
  };
  const refresh = async () => {
    await queries.invalidateQueries({ queryKey: ['policy'] });
    // Results are evaluated again in the background.
    setTimeout(() => queries.invalidateQueries(), 1500);
  };
  const { rules, health, exceptions } = draft;
  const check = (label: string, value: boolean, set: (v: boolean) => void) => (
    <label className="check">
      <input type="checkbox" checked={value} onChange={(e) => set(e.target.checked)} /> {label}
    </label>
  );
  const number = (
    label: string,
    value: number,
    set: (v: number) => void,
    attributes: { max?: number; step?: number } = {},
  ) => (
    <label className="check">
      {label}{' '}
      <input
        type="number"
        min={0}
        required
        {...attributes}
        value={Number.isNaN(value) ? '' : value}
        onChange={(e) => set(e.target.valueAsNumber)}
      />
    </label>
  );
  const options: Partial<Record<keyof Rules, ReactNode>> = {
    vulnerabilities: (
      <>
        <label className="check">
          from{' '}
          <select
            value={rules.vulnerabilities.minSeverity}
            onChange={(e) =>
              rule('vulnerabilities', {
                minSeverity: e.target.value as Rules['vulnerabilities']['minSeverity'],
              })
            }
          >
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {SEVERITY[s].label}
              </option>
            ))}
          </select>
        </label>
        <span className="row">
          below that{' '}
          <LevelSelect
            value={rules.vulnerabilities.belowThreshold}
            label="Level below the threshold"
            onChange={(belowThreshold) => rule('vulnerabilities', { belowThreshold })}
          />
        </span>
        {check('only when a fix exists', rules.vulnerabilities.onlyFixable, (onlyFixable) =>
          rule('vulnerabilities', { onlyFixable }),
        )}
        {check('ignore development', rules.vulnerabilities.ignoreDevelopment, (ignoreDevelopment) =>
          rule('vulnerabilities', { ignoreDevelopment }),
        )}
      </>
    ),
    minimumHealth: (
      <>
        {number(
          'overall',
          rules.minimumHealth.overall,
          (overall) => rule('minimumHealth', { overall }),
          { max: 100 },
        )}
        {number(
          'with confidence of',
          rules.minimumHealth.minConfidence,
          (minConfidence) => rule('minimumHealth', { minConfidence }),
          { max: 1, step: 0.05 },
        )}
        {check('direct only', rules.minimumHealth.directOnly, (directOnly) =>
          rule('minimumHealth', { directOnly }),
        )}
      </>
    ),
    staleRelease: (
      <>
        {number('older than (days)', rules.staleRelease.maxAgeDays, (maxAgeDays) =>
          rule('staleRelease', { maxAgeDays }),
        )}
        {check('direct only', rules.staleRelease.directOnly, (directOnly) =>
          rule('staleRelease', { directOnly }),
        )}
      </>
    ),
    deprecated: check('direct only', rules.deprecated.directOnly, (directOnly) =>
      rule('deprecated', { directOnly }),
    ),
    outdated: (
      <>
        <label className="check">
          from{' '}
          <select
            value={rules.outdated.minChange}
            onChange={(e) =>
              rule('outdated', { minChange: e.target.value as Rules['outdated']['minChange'] })
            }
          >
            {['patch', 'minor', 'major'].map((c) => (
              <option key={c}>{c}</option>
            ))}
          </select>
        </label>
        {check('direct only', rules.outdated.directOnly, (directOnly) =>
          rule('outdated', { directOnly }),
        )}
      </>
    ),
    licenses: (
      <div className="stack" style={{ gap: 10 }}>
        <div className="row">
          {(Object.keys(LICENSE_LABELS) as (keyof typeof LICENSE_LABELS)[])
            .filter((c) => c !== 'unknown')
            .map((c) => (
              <span key={c}>
                {check(LICENSE_LABELS[c], rules.licenses.restrictedCategories.includes(c), (on) =>
                  rule('licenses', {
                    restrictedCategories: on
                      ? [...rules.licenses.restrictedCategories, c]
                      : rules.licenses.restrictedCategories.filter((x) => x !== c),
                  }),
                )}
              </span>
            ))}
        </div>
        <ListField
          label="Always refuse (SPDX identifiers)"
          value={rules.licenses.deny}
          onChange={(deny) => rule('licenses', { deny })}
        />
        <ListField
          label="Accept only these, when set"
          value={rules.licenses.allow ?? []}
          onChange={(allow) => {
            const { allow: _, ...rest } = rules.licenses;
            setSaved(false);
            setDraft((d) => ({
              ...d,
              rules: { ...d.rules, licenses: allow.length > 0 ? { ...rest, allow } : rest },
            }));
          }}
        />
        <div className="row">
          <span className="row">
            unknown licences{' '}
            <LevelSelect
              label="Level for unknown licences"
              value={rules.licenses.unknown}
              onChange={(unknown) => rule('licenses', { unknown })}
            />
          </span>
          {check('ignore development', rules.licenses.ignoreDevelopment, (ignoreDevelopment) =>
            rule('licenses', { ignoreDevelopment }),
          )}
        </div>
      </div>
    ),
  };
  const setException = (index: number, change: Partial<Record<keyof PolicyException, string>>) => {
    setSaved(false);
    setDraft((d) => ({
      ...d,
      exceptions: d.exceptions.map((e, i) =>
        i === index
          ? (Object.fromEntries(
              Object.entries({ ...e, ...change }).filter(([k, v]) => v !== '' || k === 'reason'),
            ) as PolicyException)
          : e,
      ),
    }));
  };
  return (
    <form
      className="stack"
      onSubmit={(e) => {
        e.preventDefault();
        run(async () => {
          await api.policy.set(draft, projectId);
          setSaved(true);
          await refresh();
        });
      }}
    >
      <p className="muted">
        {current.origin === 'default' &&
          'Built-in defaults are shown. Until a policy is saved here, uploaded reports keep the verdict of the configuration they were made with.'}
        {current.origin === 'organization' && projectId && (
          <>
            This project follows the <Link href="/policy">organisation policy</Link>. Saving creates
            a policy of its own.
          </>
        )}
        {own && `Last changed ${dateTime(current.updatedAt)}.`}
        {!editable && ' Changing it needs a token with the admin role.'}
      </p>
      <fieldset disabled={!editable} className="stack">
        <Panel title="Rules">
          <div className="settings">
            {RULES.map(([name, label, note]) => [
              <div key={`${name}-label`}>
                <strong>{label}</strong>
                <div className="muted small">{note}</div>
              </div>,
              <div key={name} className="row" style={{ alignItems: 'flex-start' }}>
                <LevelSelect
                  label={label}
                  value={rules[name].level}
                  onChange={(level) => rule(name, { level } as Partial<Rules[typeof name]>)}
                />
                {rules[name].level !== 'off' && options[name] && (
                  <div className="row grow" style={{ minHeight: 34 }}>
                    {options[name]}
                  </div>
                )}
              </div>,
            ])}
          </div>
        </Panel>
        <Panel title="Health score">
          <p className="muted">
            Relative weight of each category. Weights apply to current results at once; age limits
            from the next scan on the server.
          </p>
          <div className="row" style={{ gap: 20 }}>
            {HEALTH_CATEGORIES.map((c: HealthCategory) => (
              <label key={c} className="field">
                <span>{CATEGORY_LABELS[c]}</span>
                <input
                  type="number"
                  min={0}
                  step="any"
                  required
                  value={Number.isNaN(health.weights[c]) ? '' : health.weights[c]}
                  onChange={(e) => {
                    setSaved(false);
                    const v = e.target.valueAsNumber;
                    setDraft((d) => ({
                      ...d,
                      health: { ...d.health, weights: { ...d.health.weights, [c]: v } },
                    }));
                  }}
                />
              </label>
            ))}
          </div>
          <h3>Highest possible score while an advisory applies</h3>
          <div className="row" style={{ gap: 20 }}>
            {(['malicious', 'critical', 'high'] as const).map((c) => (
              <label key={c} className="field">
                <span>{{ malicious: 'Malicious', critical: 'Critical', high: 'High' }[c]}</span>
                <input
                  type="number"
                  min={0}
                  max={100}
                  required
                  value={Number.isNaN(health.caps[c]) ? '' : health.caps[c]}
                  onChange={(e) => {
                    setSaved(false);
                    const v = e.target.valueAsNumber;
                    setDraft((d) => ({
                      ...d,
                      health: { ...d.health, caps: { ...d.health.caps, [c]: v } },
                    }));
                  }}
                />
              </label>
            ))}
          </div>
          <h3>Age of the last release</h3>
          <div className="row" style={{ gap: 20 }}>
            {(['freshReleaseDays', 'staleReleaseDays'] as const).map((c) => (
              <label key={c} className="field">
                <span>
                  {c === 'freshReleaseDays' ? 'Full marks up to (days)' : 'No marks beyond (days)'}
                </span>
                <input
                  type="number"
                  min={1}
                  required
                  value={Number.isNaN(health.thresholds[c]) ? '' : health.thresholds[c]}
                  onChange={(e) => {
                    setSaved(false);
                    const v = e.target.valueAsNumber;
                    setDraft((d) => ({
                      ...d,
                      health: { ...d.health, thresholds: { ...d.health.thresholds, [c]: v } },
                    }));
                  }}
                />
              </label>
            ))}
          </div>
        </Panel>
        <Panel
          title="Approved exceptions"
          actions={
            <button
              type="button"
              className="button"
              onClick={() =>
                setDraft((d) => ({
                  ...d,
                  exceptions: [...d.exceptions, { package: '', reason: '' }],
                }))
              }
            >
              Add exception
            </button>
          }
        >
          {exceptions.length === 0 && (
            <p className="muted">
              None. An exception silences violations for one package or advisory, with a reason and
              an optional end date.
            </p>
          )}
          <ul className="plain">
            {exceptions.map((e, i) => (
              <li key={i} className="row" style={{ alignItems: 'flex-end' }}>
                {(
                  [
                    ['package', 'Package, e.g. npm:lodash@<4.17.21'],
                    ['advisory', 'Advisory id'],
                    ['reason', 'Reason'],
                    ['approvedBy', 'Approved by'],
                  ] as const
                ).map(([field, label]) => (
                  <label key={field} className="field grow" style={{ minWidth: 150 }}>
                    <span>{label}</span>
                    <input
                      required={field === 'reason'}
                      value={e[field] ?? ''}
                      onChange={(event) => setException(i, { [field]: event.target.value })}
                    />
                  </label>
                ))}
                <label className="field">
                  <span>Until</span>
                  <input
                    type="date"
                    value={e.expires ?? ''}
                    onChange={(event) => setException(i, { expires: event.target.value })}
                  />
                </label>
                <button
                  type="button"
                  className="button danger"
                  onClick={() => {
                    setSaved(false);
                    setDraft((d) => ({ ...d, exceptions: d.exceptions.filter((_, j) => j !== i) }));
                  }}
                >
                  Remove
                </button>
              </li>
            ))}
          </ul>
        </Panel>
      </fieldset>
      {failure}
      {editable && (
        <div className="panel savebar">
          <button
            type="submit"
            className="button primary"
            disabled={busy || !dirty || problem !== undefined}
          >
            Save policy
          </button>
          {own && (
            <button
              type="button"
              className="button danger"
              disabled={busy}
              onClick={() =>
                run(async () => {
                  await api.policy.reset(projectId);
                  await refresh();
                })
              }
            >
              {projectId ? 'Use organisation policy' : 'Remove policy'}
            </button>
          )}
          <span role="status" className="muted">
            {problem && dirty
              ? `${problem.path.join('.')}: ${problem.message}`
              : dirty
                ? 'Unsaved changes'
                : saved
                  ? 'Saved. Results are being evaluated again.'
                  : ''}
          </span>
        </div>
      )}
    </form>
  );
}

const LevelSelect = ({
  value,
  onChange,
  label,
}: {
  value: Level;
  onChange: (level: Level) => void;
  label: string;
}) => (
  <select aria-label={label} value={value} onChange={(e) => onChange(e.target.value as Level)}>
    {(Object.keys(LEVELS) as Level[]).map((l) => (
      <option key={l} value={l}>
        {LEVELS[l]}
      </option>
    ))}
  </select>
);

/** Comma separated list that keeps what is being typed. */
function ListField({
  label,
  value,
  onChange,
}: {
  label: string;
  value: string[];
  onChange: (value: string[]) => void;
}) {
  const [text, setText] = useState(value.join(', '));
  return (
    <label className="field">
      <span>{label}</span>
      <input
        value={text}
        placeholder="e.g. AGPL-3.0-only, SSPL-1.0"
        onChange={(e) => {
          setText(e.target.value);
          onChange(
            e.target.value
              .split(',')
              .map((s) => s.trim())
              .filter(Boolean),
          );
        }}
      />
    </label>
  );
}
