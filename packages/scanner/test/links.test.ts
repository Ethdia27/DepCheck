import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DirectoryFiles, scanFiles } from '@depcheck/scanner';
import { expect, it } from 'vitest';

it('never reads through links that leave the project', () => {
  const base = mkdtempSync(path.join(tmpdir(), 'depcheck-links-'));
  const root = path.join(base, 'project');
  mkdirSync(root);
  writeFileSync(path.join(base, 'secrets.txt'), 'AWS_SECRET=hunter2 is not a requirement');
  writeFileSync(path.join(root, 'requirements.txt'), 'a==1.0\n-r extra.txt\n-r inside.txt\n');
  writeFileSync(path.join(root, 'shared.txt'), 'b==2.0\n');
  symlinkSync('../secrets.txt', path.join(root, 'extra.txt'));
  symlinkSync('shared.txt', path.join(root, 'inside.txt'));
  const files = new DirectoryFiles(root);
  expect(files.read('extra.txt')).toBeNull();
  const result = JSON.stringify(scanFiles(files));
  expect(result).not.toContain('hunter2');
  expect(result).toContain('"b"');

  // A project that is itself reached through a link still works.
  const link = path.join(base, 'link');
  symlinkSync(root, link);
  expect(new DirectoryFiles(link).read('shared.txt')).toBe('b==2.0\n');
});
