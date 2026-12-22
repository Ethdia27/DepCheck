import type { Graph, Project } from '@depcheck/sdk/client';
import { useQuery } from '@tanstack/react-query';
import {
  forceCollide,
  forceLink,
  forceManyBody,
  forceSimulation,
  forceX,
  forceY,
  type SimulationNodeDatum,
} from 'd3-force';
import { type PointerEvent, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'wouter';
import { api, plural, shortName } from '../api.js';
import { Load, Panel, Score, SEVERITY, SEVERITY_ORDER, SeverityBadge } from '../ui.js';

type GraphNode = Graph['nodes'][number];
interface Placed extends SimulationNodeDatum {
  node: GraphNode;
  depth: number;
  radius: number;
  x: number;
  y: number;
}
const KINDS: Record<string, string> = {
  project: 'Project',
  version: 'Package version',
  package: 'Package',
  vulnerability: 'Advisory',
  maintainer: 'Maintainer',
  license: 'Licence',
};

export function GraphTab({ project }: { project: Project }) {
  const [params, setParams] = useSearchParams();
  const focus = params.get('focus') ?? undefined;
  const scan = project.latestScan!.id;
  const graph = useQuery({
    queryKey: ['graph', project.id, scan, focus],
    queryFn: () =>
      api.projects.graph(project.id, focus ? { focus, depth: 2, limit: 200 } : { limit: 200 }),
    placeholderData: (previous) => previous,
  });
  const insights = useQuery({
    queryKey: ['insights', project.id, scan],
    queryFn: () => api.projects.insights(project.id),
  });
  const go = useCallback((id: string | null) => setParams(id ? { focus: id } : {}), [setParams]);
  return (
    <div className="stack">
      <Load query={graph}>
        {(g) => (
          <Panel
            title={focus ? `Around ${shortName(focus)}` : 'Most relevant dependencies'}
            actions={
              <span className="row">
                {g.truncated && (
                  <span className="muted">
                    Showing {plural(g.nodes.length, 'node')} of a graph with{' '}
                    {g.total.nodes.toLocaleString()} packages
                  </span>
                )}
                {focus && (
                  <button type="button" className="button" onClick={() => go(null)}>
                    Whole project
                  </button>
                )}
              </span>
            }
            flush
          >
            <GraphView graph={g} focus={focus} onFocus={go} />
          </Panel>
        )}
      </Load>
      <Load query={insights}>
        {({ singlePointsOfFailure, riskyPaths, cycles }) => (
          <div className="columns">
            <Panel title="Riskiest paths">
              {riskyPaths.length === 0 ? (
                <p className="muted">No dependency stands out.</p>
              ) : (
                <ul className="plain">
                  {riskyPaths.map((r) => (
                    <li key={r.path.join()}>
                      <button type="button" className="link" onClick={() => go(r.path.at(-1)!)}>
                        {r.path.slice(1).map(shortName).join(' › ')}
                      </button>
                      <div className="muted">{r.reasons.join('. ')}</div>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
            <Panel title="Single points of failure">
              <p className="muted">Packages that are the only way to many others.</p>
              {singlePointsOfFailure.length === 0 ? (
                <p>None found.</p>
              ) : (
                <ul className="plain">
                  {singlePointsOfFailure.map((s) => (
                    <li key={s.id}>
                      <button type="button" className="link" onClick={() => go(s.id)}>
                        {shortName(s.id)}
                      </button>
                      <div className="muted">
                        sole source of {plural(s.exclusiveDependencies, 'package')}, needed by{' '}
                        {s.dependents.toLocaleString()}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
            {cycles.length > 0 && (
              <Panel title="Circular dependencies">
                <ul className="plain">
                  {cycles.map((c) => (
                    <li key={c.join()} className="path">
                      {c.map(shortName).join(', ')}
                    </li>
                  ))}
                </ul>
              </Panel>
            )}
          </div>
        )}
      </Load>
    </div>
  );
}

/** Distance from a project, or from the focused node. */
function depths(graph: Graph, focus: string | undefined): Map<string, number> {
  const result = new Map<string, number>();
  const roots = graph.nodes.filter((n) => n.kind === 'project').map((n) => n.id);
  let layer = roots.length > 0 ? roots : focus ? [focus] : [];
  const next = Map.groupBy(graph.links, (l) => l.from);
  for (let depth = 0; layer.length > 0; depth++) {
    for (const id of layer) result.set(id, depth);
    layer = [...new Set(layer.flatMap((id) => (next.get(id) ?? []).map((l) => l.to)))].filter(
      (id) => !result.has(id),
    );
  }
  return result;
}

function layout(graph: Graph, focus: string | undefined): Map<string, Placed> {
  const depth = depths(graph, focus);
  const degree = new Map<string, number>();
  for (const l of graph.links) degree.set(l.to, (degree.get(l.to) ?? 0) + 1);
  const nodes = graph.nodes.map((node, i): Placed => {
    const d = depth.get(node.id) ?? 0;
    const radius =
      node.kind === 'project' ? 9 : 4.5 + Math.min(5, Math.sqrt(degree.get(node.id) ?? 0));
    return { node, depth: d, radius, x: d * 170, y: ((i * 97) % 400) - 200 };
  });
  const byId = new Map(nodes.map((n) => [n.node.id, n]));
  forceSimulation(nodes)
    .force(
      'link',
      forceLink<Placed, { source: string; target: string }>(
        graph.links.map((l) => ({ source: l.from, target: l.to })),
      )
        .id((n) => n.node.id)
        .distance(90)
        .strength(0.15),
    )
    .force('charge', forceManyBody().strength(-140).distanceMax(400))
    .force(
      'collide',
      forceCollide<Placed>((n) => n.radius + 9),
    )
    // Left to right follows the direction of dependency.
    .force('x', forceX<Placed>((n) => n.depth * 170).strength(0.5))
    .force('y', forceY(0).strength(0.05))
    .stop()
    .tick(220);
  return byId;
}

/** Computed colours, because a canvas cannot read custom properties. */
function readColors(element: HTMLElement) {
  const probe = element.appendChild(document.createElement('i'));
  const read = (value: string) => {
    probe.style.color = value;
    return getComputedStyle(probe).color;
  };
  const colors = {
    ink: read('var(--ink)'),
    ink2: read('var(--ink2)'),
    line: read('var(--axis)'),
    surface: read('var(--surface)'),
    mark: read('var(--mark)'),
    severity: Object.fromEntries(SEVERITY_ORDER.map((s) => [s, read(SEVERITY[s].color)])),
  };
  probe.remove();
  return colors;
}

function outline(c: CanvasRenderingContext2D, { node, x, y, radius: r }: Placed) {
  c.beginPath();
  if (node.kind === 'project') c.roundRect(x - r, y - r, r * 2, r * 2, 3);
  else if (node.kind === 'vulnerability') {
    c.moveTo(x, y - r - 2);
    c.lineTo(x + r + 2, y);
    c.lineTo(x, y + r + 2);
    c.lineTo(x - r - 2, y);
    c.closePath();
  } else if (node.kind === 'maintainer' || node.kind === 'license')
    c.rect(x - r, y - r, r * 2, r * 2);
  else c.arc(x, y, r, 0, Math.PI * 2);
}

interface View {
  x: number;
  y: number;
  scale: number;
}

function GraphView({
  graph,
  focus,
  onFocus,
}: {
  graph: Graph;
  focus: string | undefined;
  onFocus: (id: string) => void;
}) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const view = useRef<View>({ x: 0, y: 0, scale: 1 });
  const drag = useRef<{ x: number; y: number; node: Placed | null; moved: boolean } | null>(null);
  /** Fingers on the canvas; two of them zoom. */
  const touches = useRef(new Map<number, { x: number; y: number }>());
  const [hovered, setHovered] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(focus ?? null);
  const [search, setSearch] = useState('');
  const placed = useMemo(() => layout(graph, focus), [graph, focus]);
  const neighbours = useMemo(() => {
    const map = new Map<string, { id: string; out: boolean }[]>();
    for (const l of graph.links) {
      map.set(l.from, [...(map.get(l.from) ?? []), { id: l.to, out: true }]);
      map.set(l.to, [...(map.get(l.to) ?? []), { id: l.from, out: false }]);
    }
    return map;
  }, [graph]);
  const active = hovered ?? selected;

  const draw = useCallback(() => {
    const element = canvas.current;
    const c = element?.getContext('2d');
    if (!element || !c) return;
    const ratio = window.devicePixelRatio || 1;
    const { clientWidth: width, clientHeight: height } = element;
    if (
      element.width !== Math.round(width * ratio) ||
      element.height !== Math.round(height * ratio)
    ) {
      element.width = Math.round(width * ratio);
      element.height = Math.round(height * ratio);
    }
    const colors = readColors(element.parentElement!);
    const { x, y, scale } = view.current;
    c.setTransform(ratio, 0, 0, ratio, 0, 0);
    c.clearRect(0, 0, width, height);
    c.translate(x, y);
    c.scale(scale, scale);
    const near = active
      ? new Set([active, ...(neighbours.get(active) ?? []).map((n) => n.id)])
      : null;
    for (const { from, to } of graph.links) {
      const [a, b] = [placed.get(from), placed.get(to)];
      if (!a || !b) continue;
      const lit = active === from || active === to;
      c.globalAlpha = near ? (lit ? 1 : 0.15) : 0.6;
      c.strokeStyle = lit ? colors.ink2 : colors.line;
      c.lineWidth = (lit ? 1.6 : 1) / Math.sqrt(scale);
      const angle = Math.atan2(b.y - a.y, b.x - a.x);
      const [ex, ey] = [
        b.x - Math.cos(angle) * (b.radius + 3),
        b.y - Math.sin(angle) * (b.radius + 3),
      ];
      c.beginPath();
      c.moveTo(a.x, a.y);
      c.lineTo(ex, ey);
      if (scale > 0.6 || lit) {
        for (const side of [-0.45, 0.45]) {
          c.moveTo(ex, ey);
          c.lineTo(ex - Math.cos(angle + side) * 5, ey - Math.sin(angle + side) * 5);
        }
      }
      c.stroke();
    }
    for (const p of placed.values()) {
      const { node } = p;
      c.globalAlpha = near && !near.has(node.id) ? 0.2 : 1;
      outline(c, p);
      const solid = node.severity !== null || node.kind === 'project';
      const color =
        node.kind === 'project'
          ? colors.mark
          : node.severity
            ? colors.severity[node.severity]!
            : colors.ink2;
      c.fillStyle = solid ? color : colors.surface;
      c.strokeStyle = solid ? colors.surface : color;
      c.lineWidth = 1.5;
      c.fill();
      c.stroke();
      if (node.id === selected) {
        c.beginPath();
        c.arc(p.x, p.y, p.radius + 5, 0, Math.PI * 2);
        c.strokeStyle = colors.mark;
        c.lineWidth = 2;
        c.stroke();
      }
    }
    // Labels never overlap: the most relevant ones claim their space first.
    const taken: [number, number, number, number][] = [];
    const size = Math.min(13, 11 / Math.max(scale, 0.4) ** 0.5);
    c.font = `${size}px system-ui, sans-serif`;
    c.textBaseline = 'middle';
    const rank = (p: Placed) =>
      (p.node.id === active ? 1000 : 0) +
      (near?.has(p.node.id) ? 500 : 0) +
      (p.node.kind === 'project' ? 100 : 0) +
      (p.node.severity ? 50 : 0) +
      (p.node.direct ? 10 : 0) +
      p.radius;
    for (const p of [...placed.values()].sort((a, b) => rank(b) - rank(a))) {
      if (near && !near.has(p.node.id)) continue;
      const text = p.node.label.length > 34 ? `${p.node.label.slice(0, 33)}…` : p.node.label;
      const box: [number, number, number, number] = [
        p.x + p.radius + 5,
        p.y - size * 0.7,
        p.x + p.radius + 7 + c.measureText(text).width,
        p.y + size * 0.7,
      ];
      if (taken.some((t) => box[0] < t[2] && box[2] > t[0] && box[1] < t[3] && box[3] > t[1]))
        continue;
      taken.push(box);
      c.globalAlpha = 1;
      c.lineWidth = 3;
      c.strokeStyle = colors.surface;
      c.strokeText(text, box[0], p.y);
      c.fillStyle = colors.ink;
      c.fillText(text, box[0], p.y);
    }
    c.globalAlpha = 1;
  }, [graph, placed, active, selected, neighbours]);

  const fit = useCallback(() => {
    const element = canvas.current;
    if (!element || placed.size === 0) return;
    const all = [...placed.values()];
    const [x0, x1] = [
      Math.min(...all.map((p) => p.x)) - 30,
      Math.max(...all.map((p) => p.x)) + 150,
    ];
    const [y0, y1] = [Math.min(...all.map((p) => p.y)) - 30, Math.max(...all.map((p) => p.y)) + 30];
    const { clientWidth: width, clientHeight: height } = element;
    const scale = Math.min(1.4, width / (x1 - x0), height / (y1 - y0));
    view.current = {
      scale,
      x: (width - (x0 + x1) * scale) / 2,
      y: (height - (y0 + y1) * scale) / 2,
    };
  }, [placed]);

  useEffect(() => {
    fit();
    setSelected(focus ?? null);
    setHovered(null);
  }, [fit, focus]);
  useEffect(() => {
    draw();
    const observer = new ResizeObserver(draw);
    observer.observe(canvas.current!);
    const dark = window.matchMedia('(prefers-color-scheme: dark)');
    dark.addEventListener('change', draw);
    return () => {
      observer.disconnect();
      dark.removeEventListener('change', draw);
    };
  }, [draw]);

  const zoom = useCallback(
    (factor: number, at?: { x: number; y: number }) => {
      const element = canvas.current!;
      const { x: cx, y: cy } = at ?? { x: element.clientWidth / 2, y: element.clientHeight / 2 };
      const { x, y, scale } = view.current;
      const next = Math.min(4, Math.max(0.1, scale * factor));
      view.current = {
        scale: next,
        x: cx - ((cx - x) / scale) * next,
        y: cy - ((cy - y) / scale) * next,
      };
      draw();
    },
    [draw],
  );
  useEffect(() => {
    // React attaches wheel listeners passively, which cannot stop scrolling.
    const element = canvas.current!;
    const onWheel = (e: WheelEvent) => {
      if (!e.ctrlKey && !e.metaKey) return;
      e.preventDefault();
      zoom(Math.exp(-e.deltaY * 0.01), { x: e.offsetX, y: e.offsetY });
    };
    element.addEventListener('wheel', onWheel, { passive: false });
    return () => element.removeEventListener('wheel', onWheel);
  }, [zoom]);

  const position = (e: PointerEvent) => {
    const box = canvas.current!.getBoundingClientRect();
    return { x: e.clientX - box.left, y: e.clientY - box.top };
  };
  const hit = (at: { x: number; y: number }): Placed | null => {
    const { x, y, scale } = view.current;
    const [gx, gy] = [(at.x - x) / scale, (at.y - y) / scale];
    let best: Placed | null = null;
    let distance = Number.POSITIVE_INFINITY;
    for (const p of placed.values()) {
      const d = Math.hypot(p.x - gx, p.y - gy);
      if (d < distance && d < p.radius + 8 / scale) [best, distance] = [p, d];
    }
    return best;
  };

  const text = search.trim().toLowerCase();
  const chosen = selected ? placed.get(selected)?.node : undefined;
  const listed = graph.nodes
    .filter((n) => n.kind !== 'project' && n.label.toLowerCase().includes(text))
    .sort((a, b) => severityOf(a) - severityOf(b) || a.label.localeCompare(b.label));
  return (
    <div className="graph" style={{ borderTop: '1px solid var(--line)' }}>
      <div className="stage">
        <canvas
          ref={canvas}
          role="img"
          aria-label={`Dependency graph with ${graph.nodes.length} nodes. The list beside it holds the same nodes.`}
          onPointerDown={(e) => {
            const at = position(e);
            e.currentTarget.setPointerCapture(e.pointerId);
            touches.current.set(e.pointerId, at);
            drag.current = { ...at, node: hit(at), moved: false };
          }}
          onPointerMove={(e) => {
            const at = position(e);
            const d = drag.current;
            const previous = touches.current.get(e.pointerId);
            const other = [...touches.current].find(([id]) => id !== e.pointerId)?.[1];
            if (previous) touches.current.set(e.pointerId, at);
            if (previous && other) {
              if (d) d.moved = true;
              const spread = (p: { x: number; y: number }) =>
                Math.max(1, Math.hypot(p.x - other.x, p.y - other.y));
              zoom(spread(at) / spread(previous), {
                x: (at.x + other.x) / 2,
                y: (at.y + other.y) / 2,
              });
              return;
            }
            if (!d) {
              const id = hit(at)?.node.id ?? null;
              if (id !== hovered) setHovered(id);
              e.currentTarget.style.cursor = id ? 'pointer' : 'grab';
              return;
            }
            if (!d.moved && Math.hypot(at.x - d.x, at.y - d.y) < 4) return;
            d.moved = true;
            const { scale } = view.current;
            if (d.node) {
              d.node.x += (at.x - d.x) / scale;
              d.node.y += (at.y - d.y) / scale;
            } else {
              view.current.x += at.x - d.x;
              view.current.y += at.y - d.y;
            }
            [d.x, d.y] = [at.x, at.y];
            draw();
          }}
          onPointerCancel={(e) => {
            touches.current.delete(e.pointerId);
            drag.current = null;
          }}
          onPointerUp={(e) => {
            touches.current.delete(e.pointerId);
            const d = drag.current;
            drag.current = null;
            if (d && !d.moved) setSelected(d.node?.node.id ?? null);
          }}
          onPointerLeave={() => setHovered(null)}
          onDoubleClick={() =>
            selected &&
            selected !== focus &&
            placed.get(selected)?.node.kind !== 'project' &&
            onFocus(selected)
          }
        />
        <div className="controls">
          <button type="button" className="button" aria-label="Zoom in" onClick={() => zoom(1.3)}>
            +
          </button>
          <button
            type="button"
            className="button"
            aria-label="Zoom out"
            onClick={() => zoom(1 / 1.3)}
          >
            −
          </button>
          <button
            type="button"
            className="button"
            onClick={() => {
              fit();
              draw();
            }}
          >
            Fit
          </button>
        </div>
      </div>
      <aside>
        {chosen ? (
          <NodeDetail
            node={chosen}
            graph={graph}
            neighbours={neighbours.get(chosen.id) ?? []}
            focused={chosen.id === focus}
            onSelect={setSelected}
            onFocus={onFocus}
          />
        ) : (
          <>
            <div className="legend" style={{ margin: '0 0 12px' }}>
              {[...new Set(graph.nodes.flatMap((n) => n.severity ?? []))]
                .sort((a, b) => SEVERITY_ORDER.indexOf(a) - SEVERITY_ORDER.indexOf(b))
                .map((s) => (
                  <SeverityBadge key={s} severity={s} />
                ))}
              <span className="muted small">
                Filled nodes have advisories. Drag to move, pinch or Ctrl + scroll to zoom, select a
                node for details.
              </span>
            </div>
            <input
              type="search"
              placeholder="Find a node"
              aria-label="Find a node"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              style={{ width: '100%' }}
            />
            <ul className="plain">
              {listed.slice(0, 200).map((n) => (
                <li key={n.id} style={{ padding: '5px 0' }}>
                  <NodeButton node={n} onSelect={setSelected} />
                </li>
              ))}
            </ul>
            {listed.length === 0 && <p className="muted">No node matches.</p>}
          </>
        )}
      </aside>
    </div>
  );
}
const severityOf = (n: GraphNode) => (n.severity ? SEVERITY_ORDER.indexOf(n.severity) : 9);

const NodeButton = ({ node, onSelect }: { node: GraphNode; onSelect: (id: string) => void }) => (
  <button type="button" className="link" onClick={() => onSelect(node.id)}>
    {node.severity ? (
      <SeverityBadge severity={node.severity}>{node.label}</SeverityBadge>
    ) : (
      node.label
    )}
  </button>
);

function NodeDetail({
  node,
  graph,
  neighbours,
  focused,
  onSelect,
  onFocus,
}: {
  node: GraphNode;
  graph: Graph;
  neighbours: { id: string; out: boolean }[];
  focused: boolean;
  onSelect: (id: string | null) => void;
  onFocus: (id: string) => void;
}) {
  const byId = new Map(graph.nodes.map((n) => [n.id, n]));
  const list = (title: string, out: boolean) => {
    const nodes = neighbours.filter((n) => n.out === out).flatMap((n) => byId.get(n.id) ?? []);
    return (
      nodes.length > 0 && (
        <>
          <h3>{title}</h3>
          <ul className="plain">
            {nodes.map((n) => (
              <li key={n.id} style={{ padding: '4px 0' }}>
                <NodeButton node={n} onSelect={onSelect} />{' '}
                <span className="muted small">{n.kind !== 'version' && KINDS[n.kind]}</span>
              </li>
            ))}
          </ul>
        </>
      )
    );
  };
  return (
    <>
      <button type="button" className="link" onClick={() => onSelect(null)}>
        ← All nodes
      </button>
      <h2 style={{ marginTop: 10, overflowWrap: 'anywhere' }}>{node.label}</h2>
      <p className="muted">
        {KINDS[node.kind] ?? node.kind}
        {node.direct && ', direct dependency'}
      </p>
      {node.kind === 'version' && (
        <p>
          <Score value={node.health} />
        </p>
      )}
      {node.severity && (
        <p>
          <SeverityBadge severity={node.severity} />
        </p>
      )}
      {!focused && node.kind !== 'project' && (
        <button type="button" className="button" onClick={() => onFocus(node.id)}>
          Explore from here
        </button>
      )}
      {list('Depends on or has', true)}
      {list('Used by', false)}
    </>
  );
}
