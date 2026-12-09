import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

test('all externally excluded README links are independently verified over HTTP/1.1', () => {
  const workflow = readFileSync(new URL('../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  const link = readme.match(/https:\/\/cursor\.com\/en-US\/install-mcp\?[^)\s]+/)?.[0];
  assert.ok(link, 'README must retain the real Cursor MCP install destination');
  const section = workflow.split('      - name: Check README links')[1]
    ?.split('      - name: Audit runtime dependencies')[0];
  assert.ok(section, 'missing required link-check job');
  const loop = section.match(/for url in \\\s*([\s\S]*?); do/)?.[1];
  assert.ok(loop, 'missing explicit HTTP/1.1 checks');
  const probed = [...loop.matchAll(/'(https:\/\/[^']+)'/g)].map(([, url]) => url);
  const excluded = [...section.matchAll(/--exclude '([^']+)'/g)]
    .map(([, expression]) => new RegExp(expression));
  assert.ok(probed.includes(link), 'Cursor install link lacks the independent curl GET');
  assert.ok(excluded.some(rule => rule.test(link)), 'Cursor install link has no Lychee HTTP/2 exception');
  assert.equal(excluded.length, probed.length, 'every exception must have exactly one live probe');
  for (const rule of excluded) {
    assert.equal(probed.filter(url => rule.test(url)).length, 1, 'exception must match one probed URL');
  }
  assert.match(section, /curl --http1\.1 --fail --location --silent --show-error/);
});