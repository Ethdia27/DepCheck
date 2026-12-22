import type { ScanReport } from '@depcheck/core';

/** The complete report. Its shape is `ScanReportSchema` from `@depcheck/core`. */
export const renderJson = (report: ScanReport): string => `${JSON.stringify(report, null, 2)}\n`;
