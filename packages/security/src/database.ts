import { createHash } from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { DepCheckError, type Ecosystem, getEcosystem } from '@depcheck/core';
import { downloadFile } from '@depcheck/ingestion';
import { openPromise } from 'yauzl';
import type { OsvRecord } from './osv.js';

const BUCKET = 'https://osv-vulnerabilities.storage.googleapis.com';
const FORMAT = 1;
const SHARDS = 256;

export interface DatabaseInfo {
  ecosystem: string;
  format: number;
  updatedAt: string;
  records: number;
  etag?: string;
}

const shardOf = (name: string): string =>
  (createHash('sha1').update(name).digest()[0]! % SHARDS).toString(16).padStart(2, '0');

/** Drops what DepCheck never reads. The full export is over a gigabyte for npm. */
function compact(record: OsvRecord): OsvRecord {
  const malicious = record.id.startsWith('MAL-');
  const { severity, cwe_ids } = record.database_specific ?? {};
  return {
    id: record.id,
    ...(record.modified ? { modified: record.modified } : {}),
    ...(record.published ? { published: record.published } : {}),
    ...(record.aliases?.length ? { aliases: record.aliases } : {}),
    ...(record.summary ? { summary: record.summary } : {}),
    ...(record.details ? { details: record.details.slice(0, malicious ? 300 : 2000) } : {}),
    ...(record.severity ? { severity: record.severity } : {}),
    ...(record.references ? { references: record.references.slice(0, 11) } : {}),
    database_specific: { ...(severity ? { severity } : {}), ...(cwe_ids ? { cwe_ids } : {}) },
    affected: (record.affected ?? []).map((a) => ({
      ...(a.package ? { package: { ecosystem: a.package.ecosystem, name: a.package.name } } : {}),
      ...(a.ranges ? { ranges: a.ranges.filter((r) => r.type !== 'GIT') } : {}),
      ...(a.versions ? { versions: a.versions } : {}),
      ...(a.severity ? { severity: a.severity } : {}),
      ...(a.database_specific?.informational
        ? { database_specific: { informational: a.database_specific.informational } }
        : {}),
    })),
  };
}

/**
 * A local copy of OSV's bulk export, sharded by package name. Scans that use
 * it send no inventory to anyone and work without a network.
 */
export class OfflineDatabase {
  readonly #shards = new Map<string, Promise<Record<string, OsvRecord[]>>>();

  constructor(readonly directory: string) {}

  #path(ecosystem: string, file: string): string {
    return path.join(this.directory, ecosystem, file);
  }

  async info(ecosystem: Ecosystem): Promise<DatabaseInfo | null> {
    try {
      const info = JSON.parse(
        await readFile(this.#path(ecosystem, 'info.json'), 'utf8'),
      ) as DatabaseInfo;
      return info.format === FORMAT ? info : null;
    } catch {
      return null;
    }
  }

  async lookup(ecosystem: Ecosystem, name: string): Promise<OsvRecord[]> {
    const key = getEcosystem(ecosystem).normalizeName(name);
    const file = this.#path(ecosystem, `${shardOf(key)}.json`);
    let shard = this.#shards.get(file);
    if (!shard) {
      shard = readFile(file, 'utf8').then(
        (text) => JSON.parse(text) as Record<string, OsvRecord[]>,
      );
      this.#shards.set(file, shard);
    }
    const packages = await shard;
    return Object.hasOwn(packages, key) ? packages[key]! : [];
  }

  /** Downloads the export for an ecosystem. Returns null when already current. */
  async update(
    ecosystem: Ecosystem,
    options: { userAgent?: string } = {},
  ): Promise<DatabaseInfo | null> {
    const definition = getEcosystem(ecosystem);
    await mkdir(this.directory, { recursive: true });
    const archive = path.join(this.directory, `${ecosystem}.zip.tmp`);
    const current = await this.info(ecosystem);
    const result = await downloadFile(
      `${BUCKET}/${encodeURIComponent(definition.osvEcosystem)}/all.zip`,
      archive,
      { ...options, ...(current?.etag ? { etag: current.etag } : {}) },
    );
    if (result === null) {
      const refreshed = { ...current!, updatedAt: new Date().toISOString() };
      await writeFile(this.#path(ecosystem, 'info.json'), JSON.stringify(refreshed));
      return null;
    }
    try {
      return await this.import(ecosystem, archive, result.etag);
    } finally {
      await rm(archive, { force: true });
    }
  }

  /** Builds the index from an OSV `all.zip`, replacing the previous one atomically. */
  async import(ecosystem: Ecosystem, archive: string, etag?: string): Promise<DatabaseInfo> {
    const { osvEcosystem, normalizeName } = getEcosystem(ecosystem);
    const shards = new Map<string, Map<string, string[]>>();
    let records = 0;
    const zip = await openPromise(archive);
    try {
      for await (const entry of zip.eachEntry()) {
        if (!entry.fileName.endsWith('.json') || entry.uncompressedSize > 32 * 1024 * 1024)
          continue;
        const chunks: Buffer[] = [];
        for await (const chunk of await zip.openReadStreamPromise(entry))
          chunks.push(chunk as Buffer);
        const record = JSON.parse(Buffer.concat(chunks).toString('utf8')) as OsvRecord;
        if (record.withdrawn) continue;
        records++;
        const reduced = compact(record);
        const byName = Map.groupBy(
          (reduced.affected ?? []).filter((a) => a.package?.ecosystem === osvEcosystem),
          (a) => normalizeName(a.package!.name),
        );
        for (const [name, affected] of byName) {
          // One advisory can cover hundreds of packages; keep only this one's part.
          const text = JSON.stringify({ ...reduced, affected });
          const id = shardOf(name);
          const shard = shards.get(id) ?? new Map<string, string[]>();
          shards.set(id, shard);
          const list = shard.get(name);
          if (list) list.push(text);
          else shard.set(name, [text]);
        }
      }
    } finally {
      zip.close();
    }
    if (records === 0) {
      throw new DepCheckError('INVALID_RESPONSE', `The OSV export for ${ecosystem} is empty`);
    }

    const staging = this.#path(`${ecosystem}.new`, '');
    await rm(staging, { recursive: true, force: true });
    await mkdir(staging, { recursive: true });
    for (let i = 0; i < SHARDS; i++) {
      const id = i.toString(16).padStart(2, '0');
      const body = [...(shards.get(id) ?? [])]
        .map(([name, list]) => `${JSON.stringify(name)}:[${list.join(',')}]`)
        .join(',');
      await writeFile(path.join(staging, `${id}.json`), `{${body}}`);
    }
    const info: DatabaseInfo = {
      ecosystem,
      format: FORMAT,
      updatedAt: new Date().toISOString(),
      records,
      ...(etag ? { etag } : {}),
    };
    await writeFile(path.join(staging, 'info.json'), JSON.stringify(info));
    const target = this.#path(ecosystem, '');
    await rm(target, { recursive: true, force: true });
    await rename(staging, target);
    this.#shards.clear();
    return info;
  }
}
