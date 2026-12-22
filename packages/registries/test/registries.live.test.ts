import { parseConfig } from '@depcheck/core';
import { HttpClient } from '@depcheck/ingestion';
import { createRegistries, resolveProject } from '@depcheck/registries';
import { DirectoryFiles, MemoryFiles, scanFiles } from '@depcheck/scanner';
import { describe, expect, it } from 'vitest';

/** Contract checks against the real services. Run with `pnpm test:live`. */
describe.runIf(process.env.DEPCHECK_LIVE)('live registries', () => {
  const registries = createRegistries(new HttpClient(), parseConfig({}).registries);

  it.each([
    ['npm', 'express', '4.18.2'],
    ['pypi', 'requests', '2.31.0'],
    ['cargo', 'serde', '1.0.190'],
    ['maven', 'com.google.guava:guava', '32.1.3-jre'],
    ['nuget', 'serilog', '3.0.0'],
  ])('%s: %s', async (ecosystem, name, version) => {
    const profile = await registries
      .get(ecosystem)!
      .fetchProfile(name, { detail: 'full', installed: [version] });
    const published = profile.versions?.value.find((v) => v.version === version);
    expect(published?.publishedAt).toMatch(/^\d{4}-/);
    expect(profile.license?.value ?? published?.license).toBeTruthy();
    expect(profile.repository?.value).toMatch(/^https:\/\/github\.com\//);
    expect(profile.latest?.value).toBeTruthy();
  });

  it('resolves a POM to exactly what Maven resolves', async () => {
    const fixture = new DirectoryFiles(
      new URL('../../scanner/test/fixtures/maven', import.meta.url).pathname,
    );
    const oracle = scanFiles(fixture).projects[0]!;
    const manifest = scanFiles(new MemoryFiles({ 'pom.xml': fixture.read('pom.xml')! }))
      .projects[0]!;
    const resolved = await resolveProject(manifest, registries.get('maven')!);
    const keys = (p: typeof oracle) => p.dependencies.map((d) => d.key).sort();
    expect(keys(resolved)).toEqual(keys(oracle));
  });
});
