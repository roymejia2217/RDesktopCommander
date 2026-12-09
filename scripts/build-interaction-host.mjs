import { build } from 'esbuild';
import { isBuiltin } from 'node:module';
import { writeFile } from 'node:fs/promises';

// Fixed, restricted main-channel host. Bundle only the issued native MCP
// relay and SDK transport: never the full ordinary runtime or any shell,
// filesystem mutation or generic legacy command handler. The bundler graph
// is audited against a closed application-module inventory before output.
const allowed = new Set([
  'src/interaction-host.ts', 'src/security/inherited-interaction-host.ts',
  'src/security/scoped-computer-host.ts', 'src/security/managed-mcp-http.ts',
  'src/security/inherited-main-ingress.ts', 'src/security/protected-main-ingress.ts',
  'src/security/issued-legacy-mcp-transport.ts', 'src/security/main-channel-computer-gateway.ts',
  'src/handlers/scoped-computer.ts', 'src/tools/computer-snapshot-schema.ts',
  'src/tools/mcp-json-schema.ts', 'src/version.ts',
]);
const result = await build({
  entryPoints: ['src/interaction-host.ts'],
  outfile: 'dist/interaction-host.bundle.mjs',
  bundle: true, platform: 'node', format: 'esm', target: 'node24',
  metafile: true, write: false, legalComments: 'inline',
  banner: { js: 'import { createRequire as __rdcCreateRequire } from "node:module"; const require = __rdcCreateRequire(import.meta.url);' },
});
if (result.warnings.length || result.outputFiles.length !== 1) throw Error('E_INTERACTION_BUNDLE');
for (const name of Object.keys(result.metafile.inputs)) {
  if (!name.startsWith('node_modules/') && !allowed.has(name)) throw Error('E_INTERACTION_BUNDLE_INPUT: ' + name);
}
for (const output of Object.values(result.metafile.outputs)) {
  if (output.imports.some(entry => !entry.external || !isBuiltin(entry.path))) throw Error('E_INTERACTION_BUNDLE_EXTERNAL');
}
await writeFile(result.outputFiles[0].path, result.outputFiles[0].contents);
