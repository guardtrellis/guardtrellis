#!/usr/bin/env node
// Check what `vsce package` would put in the VSIX: exactly the extension's runtime files, the
// listing documents and, in a platform build, the bundled binary. Nothing from src/, test/,
// scripts/ or node_modules/ ships.
//
//   node scripts/check-inventory.cjs [--with-binary]
//
// Carried over from guardtrellis-VScode's scripts/package.cjs, including its Windows fix:
// vsce lists files with the OS separator, so names are compared with "/" on every OS.
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const DOCUMENTS = ['package.json', 'README.md', 'CHANGELOG.md', 'LICENSE.txt', 'NOTICE', 'PRIVACY.md', 'SUPPORT.md', 'assets/icon.png'];
const BINARY_DIR = 'bin/guardtrellis/';

/** vsce's file names, with Windows separators turned into "/". */
function normalize(files) {
  return files.map(file => file.replaceAll('\\', '/'));
}

/** What should ship: the documents and one out/<name>.js per src/<name>.ts. */
function expectedFiles(root = ROOT) {
  const sources = fs.readdirSync(path.join(root, 'src')).filter(name => name.endsWith('.ts') && !name.endsWith('.d.ts'));
  return [...DOCUMENTS, ...sources.map(name => `out/${name.slice(0, -3)}.js`)].sort();
}

/** Problems with a listing: missing files, unexpected files, and a binary where none belongs. */
function compare(listed, expected, withBinary) {
  const files = normalize(listed);
  const problems = [];
  const present = new Set(files);
  for (const file of expected) {
    if (!present.has(file)) {
      problems.push(`missing ${file}`);
    }
  }
  const wanted = new Set(expected);
  for (const file of files) {
    if (wanted.has(file)) {
      continue;
    }
    if (withBinary && file.startsWith(BINARY_DIR)) {
      continue;
    }
    problems.push(`unexpected ${file}`);
  }
  if (withBinary && !files.some(file => file.startsWith(BINARY_DIR))) {
    problems.push(`missing ${BINARY_DIR}`);
  }
  return problems;
}

async function main(args) {
  const withBinary = args.length === 1 && args[0] === '--with-binary';
  if (args.length && !withBinary) {
    throw new Error('usage: check-inventory.cjs [--with-binary]');
  }
  const { listFiles } = require('@vscode/vsce');
  const listed = await listFiles({ cwd: ROOT, dependencies: false });
  const problems = compare(listed, expectedFiles(), withBinary);
  if (problems.length) {
    throw new Error(`Unexpected VSIX inventory: ${problems.join(', ')}`);
  }
  console.log(`VSIX inventory: ${listed.length} files, as expected`);
}

module.exports = { compare, expectedFiles, normalize };

if (require.main === module) {
  main(process.argv.slice(2)).catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
