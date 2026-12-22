import type { ScanReport } from '@depcheck/core';
import { renderHtml } from './html.js';
import { renderJson } from './json.js';
import { renderMarkdown } from './markdown.js';
import { renderSarif } from './sarif.js';
import { renderTerminal } from './terminal.js';

export { indexDependencies, manifestOf, plural } from './format.js';
export { escapeMarkdown, type MarkdownOptions, renderMarkdown } from './markdown.js';
export type { SarifOptions } from './sarif.js';
export { renderTerminal, type TerminalOptions } from './terminal.js';
export { renderHtml, renderJson, renderSarif };

export const FORMATS = ['terminal', 'json', 'html', 'markdown', 'sarif'] as const;
export type Format = (typeof FORMATS)[number];

/** Renders with default options. */
export function render(report: ScanReport, format: Format): string {
  switch (format) {
    case 'json':
      return renderJson(report);
    case 'html':
      return renderHtml(report);
    case 'markdown':
      return renderMarkdown(report);
    case 'sarif':
      return renderSarif(report);
    default:
      return renderTerminal(report);
  }
}
