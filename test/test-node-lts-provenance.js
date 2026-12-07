import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from 'yaml';

const workflows = new URL('../.github/workflows/', import.meta.url);
const pinnedAction = 'actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38';
const version = '24.23.0';

test('pre-push native portable gate includes CommonJS distribution checks', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.ok(pkg.scripts['test:unit'].includes('"test/test*.cjs"'),
    'mandatory unit hook must include the native portable gate .cjs tests');
});

test('all Node 24 workflow producers use one exact current LTS patch', () => {
  let checked = 0;
  for (const file of readdirSync(workflows).filter(name => /\.ya?ml$/.test(name))) {
    const doc = parse(readFileSync(new URL(file, workflows), 'utf8'), { uniqueKeys: true });
    for (const [jobName, job] of Object.entries(doc.jobs ?? {})) {
      for (const step of job.steps ?? []) {
        if (!step.uses?.startsWith('actions/setup-node@')) continue;
        assert.equal(step.uses, pinnedAction, file + ':' + jobName);
        if (step.with?.['node-version'] === '22.19.0') continue; // Separate compatibility baseline.
        assert.equal(step.with?.['node-version'], version, file + ':' + jobName);
        checked++;
      }
    }
  }
  assert.ok(checked >= 12, 'Lost the reviewed Node 24 build and acceptance coverage');
});
