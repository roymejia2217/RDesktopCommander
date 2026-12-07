import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
function workflow(filename) {
  return YAML.parse(fs.readFileSync(path.join(root, '.github/workflows', filename), 'utf8'));
}
function position(steps, id) {
  const index = steps.findIndex(step => step.id === id);
  assert.notEqual(index, -1, 'Missing enforced workflow step: ' + id);
  return index;
}
function assertNoResearchBuild(steps) {
  for (const step of steps) {
    assert.doesNotMatch(step.run ?? '', /receiver-test-fixture|--features|research_impl/,
      'A released native binary may not compile research-only FFI');
  }
}
test('portable distribution excludes native authority and retains separate security acceptance', () => {
  const config = workflow('distribution-candidate.yml');
  const producer = config.jobs['portable-candidate'];
  const consumer = config.jobs['portable-acceptance'];
  assert.equal(config.env?.JDC_CANDIDATE_INCLUDE_NATIVE, '0');
  assert.deepEqual(producer.strategy.matrix.include.map(p => p.target).sort(),
    ['linux-x64', 'win32-x64']);
  assert.deepEqual(consumer.strategy.matrix, producer.strategy.matrix);
  assert.deepEqual(consumer.needs,
    ['portable-candidate', 'windows-operator-ui', 'linux-operator-ui', 'windows-interaction-payload']);
  const producerSteps = producer.steps;
  const stageIds = ['portable_stage', 'portable_stage_integrity', 'portable_smoke'];
  const indices = stageIds.map(id => position(producerSteps, id));
  for (const [index, command] of indices.map((index, i) => [index, ['build', 'verify', 'smoke'][i]])) {
    assert.equal(producerSteps[index].run, `node scripts/distribution-candidate.mjs ${command}`);
  }
  assert.deepEqual(indices, [...indices].sort((a, b) => a - b),
    'Authorization, packaging and exact-archive checks must retain order');
  const consumerSteps = consumer.steps;
  const downloaded = position(consumerSteps, 'portable_download');
  const verify = position(consumerSteps, 'portable_roundtrip');
  assert.match(consumerSteps[downloaded].uses, /^actions\/download-artifact@/);
  assert.ok(downloaded < verify, 'the original uploaded archive must be validated before extraction');
  assert.match(consumerSteps[verify].run, /distribution-candidate\.mjs roundtrip/);
  // The only Rust toolchain commands allowed here install the pinned
  // compiler and generator for the CPU-only WASM kernel. Native authority
  // and N-API compilation remain excluded, including from the consumer.
  const allowedWasmTools = [
    'rustup toolchain install 1.97.0 --profile minimal --target wasm32-unknown-unknown',
    "cargo +1.97.0 install wasm-bindgen-cli --version '=0.2.130' --locked",
  ];
  assert.equal(config.env?.JDC_CANDIDATE_FUZZY_KERNEL, '1');
  assert.deepEqual(producerSteps.map(step => step.run ?? '').filter(run => /\b(?:cargo|rustup)\b/.test(run)), allowedWasmTools);
  assert.ok(producerSteps.some(step => step.run?.trim() === 'npm run build\nnpm run build:fuzzy-kernel'));
  assert.ok(consumerSteps.some(step => step.env?.RDC_FUZZY_ENGINE === 'wasm' &&
    step.run?.includes('test/integration/fuzzy-search-mcp.mjs --candidate')));
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts['build:fuzzy-kernel'],
    'cargo +1.97.0 build --locked --manifest-path native/fuzzy-kernel/Cargo.toml --release --target wasm32-unknown-unknown && wasm-bindgen --target nodejs --out-dir dist/tools/fuzzy-kernel --out-name fuzzy_kernel native/fuzzy-kernel/target/wasm32-unknown-unknown/release/rdc_fuzzy_kernel.wasm && shx mv dist/tools/fuzzy-kernel/fuzzy_kernel.js dist/tools/fuzzy-kernel/fuzzy_kernel.cjs');
  for (const steps of [producerSteps, consumerSteps]) {
    assertNoResearchBuild(steps);
    if (steps === consumerSteps) {
      assert.ok(steps.every(step => !/\b(?:cargo|rustup)\b/.test(step.run ?? '')),
        'Independent package acceptance must never rebuild Rust authority');
    }
    assert.ok(steps.every(step =>
      !/native addon from locked source|native dependency lock|native addon surface before staging/i.test(step.name ?? '')),
    'Native ownership proofs belong only to dedicated T011 feasibility CI');
  }
});
test('native security matrix checks API denial across supported Node versions', () => {
  const job = workflow('t011-capability-feasibility.yml').jobs['native-probe'];
  assert.deepEqual(job.strategy.matrix.include.map(p => p.target).sort(),
    ['linux-x64', 'win32-x64']);
  const steps = job.steps;
  assertNoResearchBuild(steps);
  for (const nodeVersion of ['22.19', '24']) {
    const id = nodeVersion === '22.19' ? 'native_api_node22' : 'native_api_node24';
    const index = position(steps, id);
    assert.match(steps[index].run, /capability-default-surface\.test\.cjs/);
  }
  const linux = steps[position(steps, 'linux_custody_acceptance')];
  const windows = steps[position(steps, 'windows_custody_acceptance')];
  assert.equal(linux.if, "matrix.target == 'linux-x64'");
  assert.equal(windows.if, "matrix.target == 'win32-x64'");
  assert.match(linux.run, /bash test\/security\/t011-linux-custody-acceptance\.sh/);
  assert.match(windows.run, /pwsh -NoProfile -File test\/security\/t011-windows-custody-acceptance\.ps1/);
  assert.match(steps[position(steps, 'native_module_lint')].run, /cargo \+1\.91\.1 clippy/);
  const artifact = steps[position(steps, 'native_proof_integrity')];
  assert.match(artifact.uses, /^actions\/upload-artifact@/);
  assert.match(artifact.with.name, /^UNPUBLISHED-/);
  assert.equal(artifact.with['retention-days'], 1);
  assert.equal(artifact.with['if-no-files-found'], 'error');
});


test('interaction acceptance uses the verified portable runtime after archive roundtrip', () => {
  const consumer = workflow('distribution-candidate.yml').jobs['portable-acceptance'];
  const step = consumer.steps[position(consumer.steps, 'packaged_interaction_acceptance')];
  assert.ok(position(consumer.steps, 'portable_roundtrip') < position(consumer.steps, 'packaged_interaction_acceptance'));
  assert.equal(step.if, "matrix.target == 'win32-x64'");
  assert.match(step.run, /JDC_BROWSER_ACCEPTANCE_CANDIDATE/);
  assert.match(step.run, /runtime\/node\.exe/);
  assert.match(step.run, /& \$runtime --env-file=test\/test\.env .*--test-concurrency=1/);
  for (const file of ['test/integration/scoped-browser.test.mjs', 'test/security/t011-interaction-lifecycle.test.mjs', 'test/security/t011-official-tunnel-browser.test.mjs', 'test/security/t011-interaction-enrollment.test.mjs']) {
    assert.ok(step.run.includes(file), file);
  }
  assert.doesNotMatch(step.run, /npm run test:browser:realhost/);
});


test('protected installer consumes exact native interaction artifact, without provisioning service or keys', () => {
  const producer = workflow('windows-interaction-payload.yml');
  const config = workflow('distribution-candidate.yml');
  const consumer = config.jobs['portable-acceptance'];
  assert.equal(config.jobs['windows-interaction-payload'].uses, './.github/workflows/windows-interaction-payload.yml');
  assert.ok(consumer.needs.includes('windows-interaction-payload'));
  const producerSteps = producer.jobs['payload'].steps;
  const build = producerSteps[position(producerSteps, 'native_interaction_build')];
  assert.match(build.run, /cargo \+1\.91\.1 build --release --locked/);
  assert.doesNotMatch(build.run, /--features|scm-proof/);
  assert.match(build.run, /node scripts\/build-interaction-host\.mjs/);
  assert.match(build.run, /dotnet restore \$project --locked-mode/);
  assert.match(build.run, /dotnet publish \$project -c Release --no-restore/);
  for (const binary of ['rdc-interaction-launcher', 'rdc-interaction-host', 'rdc-interaction-operator', 'rdc-interaction-issued-operator', 'rdc-interaction-commission']) assert.ok(build.run.includes('--bin ' + binary));
  const download = consumer.steps[position(consumer.steps, 'interaction_payload_download')];
  const verify = consumer.steps[position(consumer.steps, 'interaction_payload_verify')];
  assert.match(download.with['artifact-ids'], /needs\.windows-interaction-payload\.outputs\.artifact_id/);
  assert.match(verify.run, /interaction-payload\.mjs verify/);
  assert.match(verify.run, /JDC_INTERACTION_PAYLOAD_MANIFEST_SHA256/);
  assert.ok(position(consumer.steps, 'interaction_payload_download') < position(consumer.steps, 'interaction_payload_verify'));
  assert.ok(position(consumer.steps, 'interaction_payload_verify') < consumer.steps.findIndex(s => s.name === 'Compile Inno Setup installer candidate'));
});
