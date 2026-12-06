// Test-only resolver: the ordinary suite uses its built source; distribution
// acceptance uses only the independently verified candidate and its own Node.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, realpath } from 'node:fs/promises';
import { isAbsolute, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

// The isolated interaction-host bundle is shipped only in the separately
// inventoried protected installer. It must never become a portable candidate
// dependency or be accepted from an unrelated portable manifest.
const portableModules = Object.freeze([
  'dist/server.js', 'dist/security/owned-browser-session.js',
  'dist/handlers/scoped-computer.js', 'dist/security/scoped-computer-host.js',
]);
const sourceOnlyModules = Object.freeze(['dist/interaction-host.bundle.mjs']);
const sourceRoot = fileURLToPath(new URL('../../../', import.meta.url));

export async function resolveInteractionAcceptanceRuntime({
  candidateRoot, expectedSource, executable = process.execPath,
} = {
  candidateRoot: process.env.JDC_BROWSER_ACCEPTANCE_CANDIDATE,
  expectedSource: process.env.JDC_CANDIDATE_SOURCE_SHA,
}) {
  let root = sourceRoot;
  if (candidateRoot !== undefined) {
    assert.ok(isAbsolute(candidateRoot), 'An absolute verified candidate root is required');
    assert.match(expectedSource ?? '', /^[a-f0-9]{40}$/, 'An exact candidate source SHA is required');
    root = await realpath(candidateRoot);
    const manifest = JSON.parse(await readFile(join(root, 'candidate-manifest.json'), 'utf8'));
    const expectedExecutable = process.platform === 'win32' ? 'runtime/node.exe' : 'runtime/node';
    assert.equal(manifest.schemaVersion, 1);
    assert.equal(manifest.kind, 'unpublished-portable-node-candidate');
    assert.equal(manifest.releaseEligible, false);
    assert.equal(manifest.sourceCommit, expectedSource);
    assert.equal(manifest.target, process.platform + '-' + process.arch);
    assert.equal(manifest.nodeVersion, process.version);
    assert.equal(manifest.entrypoint, 'dist/index.js');
    assert.equal(manifest.runtimeExecutable, expectedExecutable);
    assert.equal(await realpath(executable), await realpath(join(root, expectedExecutable)), 'Use the packaged Node runtime');
    for (const path of portableModules) {
      const matches = manifest.files.filter(record => record.path === path);
      assert.equal(matches.length, 1, 'Missing or ambiguous candidate module: ' + path);
      const bytes = await readFile(join(root, path));
      assert.equal(bytes.length, matches[0].byteLength);
      assert.equal(createHash('sha256').update(bytes).digest('hex'), matches[0].sha256);
    }
  }
  return Object.freeze({ root, module(path) {
    assert.ok(portableModules.includes(path) ||
      (candidateRoot === undefined && sourceOnlyModules.includes(path)),
    'Unexpected interaction module (not a portable candidate module)');
    return pathToFileURL(join(root, path));
  } });
}
