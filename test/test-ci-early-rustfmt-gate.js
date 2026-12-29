import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import YAML from 'yaml';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const workflow = YAML.parse(readFileSync(path.join(root, '.github/workflows/ci.yml'), 'utf8'));
const jobs = workflow.jobs ?? {};

test('rustfmt runs before every expensive CI job', () => {
  const formatter = jobs.rustfmt;
  assert.ok(formatter, 'a standalone rustfmt job must exist');
  assert.equal(formatter.name, 'Native Rust Formatting');
  assert.equal(formatter['runs-on'], 'ubuntu-24.04');
  assert.equal(formatter.needs, undefined, 'formatting must not await a compilation');
  const checkout = formatter.steps.find((step) => step.name === 'Check out repository');
  const [checkoutAction, pinnedCommit] = (checkout?.uses ?? '').split('@');
  assert.equal(checkoutAction, 'actions/checkout');
  assert.equal(pinnedCommit?.length, 40);
  assert.match(pinnedCommit, /^[a-f0-9]+$/);
  assert.equal(checkout.with?.['persist-credentials'], false);
  const check = formatter.steps.find((step) => step.name === 'Enforce rustfmt on every native crate');
  assert.ok(check, 'every native crate must be checked by cargo fmt');
  assert.ok(check.run.includes('cargo fmt --manifest-path "$manifest" --all -- --check'));
  assert.ok(check.run.includes("git ls-files 'native/**/Cargo.toml'"));
  for (const name of ['node-22-minimum', 'windows-ui-bridge', 'fuzzy-kernel']) {
    assert.equal(jobs[name]?.needs, 'rustfmt', name + ' must wait for formatting success');
  }
});

test('required CI never passes or skips on a failed prerequisite', () => {
  const required = jobs['required-ci'];
  assert.deepEqual(required.needs, ['rustfmt', 'node-22-minimum', 'windows-ui-bridge', 'fuzzy-kernel']);
  assert.equal(required.if, '$' + '{{ always() && !cancelled() }}',
    'an upstream failure must still start Required CI and report failure');
  const guard = required.steps[0];
  assert.equal(guard.name, 'Require successful early formatting and compatibility checks');
  assert.equal(guard.env.FORMAT_RESULT, '$' + '{{ needs.rustfmt.result }}');
  assert.equal(guard.env.NODE_RESULT, '$' + "{{ needs['node-22-minimum'].result }}");
  assert.equal(guard.env.UI_RESULT, '$' + "{{ needs['windows-ui-bridge'].result }}");
  assert.equal(guard.env.WASM_RESULT, '$' + "{{ needs['fuzzy-kernel'].result }}");
  assert.ok(guard.run.includes('for result in "$FORMAT_RESULT" "$NODE_RESULT" "$UI_RESULT" "$WASM_RESULT"'));
  assert.ok(guard.run.includes('if [ "$result" != success ]; then'));
  assert.ok(guard.run.includes('exit 1'));
  assert.ok(!required.steps.some((step) => step.name === 'Enforce rustfmt on every native crate'),
    'rustfmt must not be deferred until the expensive required job');
});
