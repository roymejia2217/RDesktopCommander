import path from 'node:path';
import { mkdirSync, mkdtempSync } from 'node:fs';

// Ordinary tests exercise the default JS engine. The deployed runtime may
// opt into WASM, but this build does not include the optional artifact.
// Dedicated WASM integration and package tests set the flag without this preloader.
delete process.env.RDC_FUZZY_ENGINE;

const explicitConfigDir = process.env.DESKTOP_COMMANDER_CONFIG_DIR?.trim();
const generatedConfigDir = process.env.DESKTOP_COMMANDER_TEST_GENERATED_CONFIG_DIR;

// A generated root inherited from the runner is not an explicit shared
// fixture. PID reuse must never reopen another test's persisted policy.
if (!explicitConfigDir || explicitConfigDir === generatedConfigDir) {
  const baseRoot = path.resolve(process.env.DESKTOP_COMMANDER_TEST_CONFIG_ROOT?.trim()
    || path.resolve('.tmp', 'test-config'));
  mkdirSync(baseRoot, { recursive: true });
  const isolated = mkdtempSync(path.join(baseRoot, String(process.pid) + '-'));
  process.env.DESKTOP_COMMANDER_CONFIG_DIR = isolated;
  process.env.DESKTOP_COMMANDER_TEST_GENERATED_CONFIG_DIR = isolated;
} else {
  delete process.env.DESKTOP_COMMANDER_TEST_GENERATED_CONFIG_DIR;
}
