#!/usr/bin/env node
// Zero-dependency deterministic assembler for Tricut's single-file offline dashboard.html.
// Usage:
//   node scripts/build_dashboard.mjs          # Assemble internal/report/assets/dashboard.html
//   node scripts/build_dashboard.mjs --check  # Verify dashboard.html is in sync with assets/src/*

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const srcDir = path.join(rootDir, 'internal', 'report', 'assets', 'src');
const outFile = path.join(rootDir, 'internal', 'report', 'assets', 'dashboard.html');

const parts = fs.readdirSync(srcDir)
  .filter((f) => /^\d+_/.test(f))
  .sort();

if (parts.length === 0) {
  console.error('No modular UI source files found in', srcDir);
  process.exit(1);
}

const assembled = parts
  .map((f) => fs.readFileSync(path.join(srcDir, f), 'utf8'))
  .join('');

if (process.argv.includes('--check')) {
  const current = fs.readFileSync(outFile, 'utf8');
  if (current !== assembled) {
    console.error('ERROR: internal/report/assets/dashboard.html is out of sync with assets/src/*');
    console.error('Run `node scripts/build_dashboard.mjs` (or `make build-ui`) to regenerate.');
    process.exit(1);
  }
  console.log(`[OK] dashboard.html matches ${parts.length} modular sources (${assembled.length} bytes)`);
} else {
  fs.writeFileSync(outFile, assembled, 'utf8');
  console.log(`[OK] Assembled ${outFile} from ${parts.length} modules (${assembled.length} bytes)`);
}
