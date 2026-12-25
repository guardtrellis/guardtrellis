#!/usr/bin/env node
// Check what ships: exactly the extension's runtime files and listing documents, and in a
// platform build the bundled binary, its digest file and the third-party notices. Nothing
// from src/, test/, scripts/ or node_modules/, and no development fields in package.json.
//
//   node scripts/check-inventory.cjs                 what `vsce package` would take from this folder
//   node scripts/check-inventory.cjs --staged DIR    a folder made by scripts/stage.cjs
//   node scripts/check-inventory.cjs --vsix FILE     a built platform VSIX: also the bundled
//                                                    build manifest against guardtrellis-binary.json
//     add --binary-sbom FILE to compare the VSIX sidecar with the CLI archive inventory
//
// Carried over from guardtrellis-VScode's scripts/package.cjs, including its Windows fix:
// vsce lists files with the OS separator, so names are compared with "/" on every OS.
'use strict';

const { createHash } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { isDeepStrictEqual } = require('node:util');

const ROOT = path.resolve(__dirname, '..');
const DOCUMENTS = ['package.json', 'README.md', 'CHANGELOG.md', 'LICENSE.txt', 'NOTICE', 'PRIVACY.md', 'SUPPORT.md', 'assets/icon.png'];
const PLATFORM_FILES = ['ThirdPartyNotices.txt', 'guardtrellis-binary.json'];
const BINARY_DIR = 'bin/guardtrellis/';
const DEVELOPMENT_FIELDS = ['scripts', 'devDependencies', 'private'];

/** vsce's file names, with Windows separators turned into "/". */
function normalize(files) {
  return files.map(file => file.replaceAll('\\', '/'));
}

/** What should ship: the documents and one out/<name>.js per src/<name>.ts. */
function expectedFiles(root = ROOT, platform = false) {
  const sources = fs.readdirSync(path.join(root, 'src')).filter(name => name.endsWith('.ts') && !name.endsWith('.d.ts'));
  return [...DOCUMENTS, ...(platform ? PLATFORM_FILES : []), ...sources.map(name => `out/${name.slice(0, -3)}.js`)].sort();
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

/** Development fields that must not ship in package.json. */
function developmentFields(manifest) {
  return DEVELOPMENT_FIELDS.filter(field => Object.hasOwn(manifest, field)).map(field => `package.json carries ${field}`);
}

function readZip(file) {
  const yauzl = require('yauzl');
  return new Promise((resolve, reject) => {
    yauzl.open(file, { lazyEntries: true }, (error, zip) => {
      if (error) {
        reject(error);
        return;
      }
      const entries = new Map();
      zip.on('entry', entry => {
        if (entry.fileName.endsWith('/')) {
          zip.readEntry();
          return;
        }
        zip.openReadStream(entry, (streamError, stream) => {
          if (streamError) {
            reject(streamError);
            return;
          }
          const chunks = [];
          stream.on('data', chunk => chunks.push(chunk));
          stream.on('end', () => {
            entries.set(entry.fileName, Buffer.concat(chunks));
            zip.readEntry();
          });
        });
      });
      zip.on('end', () => resolve(entries));
      zip.on('error', reject);
      zip.readEntry();
    });
  });
}

/** Problems with a built platform VSIX (entries: name -> bytes). */
function checkVsix(entries, root = ROOT) {
  // vsce stores the readme and changelog under lower-case names.
  const renamed = { 'readme.md': 'README.md', 'changelog.md': 'CHANGELOG.md' };
  const files = [...entries.keys()].filter(name => name.startsWith('extension/'))
    .map(name => name.slice('extension/'.length)).map(name => renamed[name] ?? name);
  const problems = compare(files, expectedFiles(root, true), true);
  const manifest = entries.get('extension/package.json');
  if (manifest) {
    problems.push(...developmentFields(JSON.parse(manifest.toString('utf8'))));
  }
  const digestFile = entries.get('extension/guardtrellis-binary.json');
  const binary = [...entries.keys()].find(name => /^extension\/bin\/guardtrellis\/guardtrellis(\.exe)?$/.test(name));
  const buildManifest = entries.get('extension/bin/guardtrellis/guardtrellis-manifest.json');
  if (!binary) {
    problems.push('missing bin/guardtrellis/guardtrellis[.exe]');
  } else if (!buildManifest) {
    problems.push('missing bin/guardtrellis/guardtrellis-manifest.json');
  } else if (digestFile) {
    const expected = JSON.parse(digestFile.toString('utf8')).manifest_sha256;
    const actual = createHash('sha256').update(buildManifest).digest('hex');
    if (expected !== actual) {
      problems.push('guardtrellis-binary.json does not match the bundled build manifest');
    }
  }
  const notices = entries.get('extension/ThirdPartyNotices.txt');
  if (notices && notices.length < 100) {
    problems.push('ThirdPartyNotices.txt is empty');
  }
  return problems;
}

// No npm modules ship in this arm. The VSIX has one direct dependency, the bundled CLI.
function checkSbom(doc, source) {
  const root = doc.metadata?.component;
  const binary = doc.components?.[0];
  if (root?.name !== 'guardtrellis-vscode' || !root['bom-ref'] || doc.components?.length !== 1 ||
      binary?.name !== 'guardtrellis' || !binary['bom-ref'] || binary['bom-ref'] === root['bom-ref']) {
    return ['VSIX SBOM must identify the extension and only its bundled CLI'];
  }
  if (!Array.isArray(source.components) || !source.components.length ||
      !isDeepStrictEqual(binary.components, source.components)) {
    return ['VSIX SBOM does not include the complete CLI inventory'];
  }
  const edges = doc.dependencies;
  if (!Array.isArray(edges) || edges.length !== 2 ||
      !isDeepStrictEqual(edges.find(edge => edge.ref === root['bom-ref'])?.dependsOn, [binary['bom-ref']]) ||
      !isDeepStrictEqual(edges.find(edge => edge.ref === binary['bom-ref'])?.dependsOn, [])) {
    return ['VSIX SBOM must link the extension to the bundled CLI exactly once'];
  }
  return [];
}

async function main(args) {
  let problems;
  let what;
  if (args.length === 0) {
    const { listFiles } = require('@vscode/vsce');
    const listed = await listFiles({ cwd: ROOT, dependencies: false });
    problems = compare(listed, expectedFiles(), false);
    what = `${listed.length} files`;
  } else if (args.length === 2 && args[0] === '--staged') {
    const { listFiles } = require('@vscode/vsce');
    const staged = path.resolve(args[1]);
    const listed = await listFiles({ cwd: staged, dependencies: false });
    problems = [
      ...compare(listed, expectedFiles(ROOT, true), false),
      ...developmentFields(JSON.parse(fs.readFileSync(path.join(staged, 'package.json'), 'utf8'))),
    ];
    what = `${listed.length} staged files`;
  } else if (args[0] === '--vsix' && (args.length === 2 || (args.length === 4 && args[2] === '--binary-sbom'))) {
    const entries = await readZip(path.resolve(args[1]));
    problems = checkVsix(entries);
    if (args.length === 4) {
      const readJson = file => JSON.parse(fs.readFileSync(file, 'utf8'));
      problems.push(...checkSbom(readJson(`${args[1]}.cdx.json`), readJson(args[3])));
    }
    what = `${entries.size} VSIX entries`;
  } else {
    throw new Error('usage: check-inventory.cjs [--staged DIR | --vsix FILE [--binary-sbom FILE]]');
  }
  if (problems.length) {
    throw new Error(`Unexpected VSIX inventory: ${problems.join(', ')}`);
  }
  console.log(`VSIX inventory: ${what}, as expected`);
}

module.exports = { checkSbom, checkVsix, compare, developmentFields, expectedFiles, normalize };

if (require.main === module) {
  main(process.argv.slice(2)).catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
