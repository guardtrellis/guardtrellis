#!/usr/bin/env node
// Stage the extension for packaging: exactly what ships, in a fresh folder, so the platform
// VSIX builder (packaging/vsix/build_platform_vsix.py) never sees src/, test/, node_modules/
// or development fields.
//
//   node scripts/stage.cjs --out DIR --manifest-sha256 HEX --binary-version V --notices FILE
//
// - copies the compiled extension (out/*.js) and the listing documents;
// - writes package.json without scripts, devDependencies or private. The extension has no npm
//   runtime dependencies. Copying its development lockfile makes npm report unshipped tools;
// - writes guardtrellis-binary.json: the SHA-256 of the build manifest
//   (guardtrellis-manifest.json, every file of the one-folder build) and the version of the
//   binary the builder will put at bin/guardtrellis/ (the extension refuses a bundled build
//   that does not match);
// - copies the third-party notices generated from the binary build's SBOM
//   (scripts/third-party-notices.cjs) to ThirdPartyNotices.txt.
// DIR must not exist: nothing is ever overwritten, and every file is created exclusively.
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const GENERATED = new Set(['ThirdPartyNotices.txt', 'guardtrellis-binary.json']);
const DEVELOPMENT_FIELDS = ['scripts', 'devDependencies', 'private'];

function parse(args) {
  const options = {};
  for (let index = 0; index < args.length; index += 2) {
    const [name, value] = [args[index], args[index + 1]];
    if (!['--out', '--manifest-sha256', '--binary-version', '--notices'].includes(name) || value === undefined) {
      throw new Error('usage: stage.cjs --out DIR --manifest-sha256 HEX --binary-version V --notices FILE');
    }
    options[name.slice(2)] = value;
  }
  if (!options.out || !options['manifest-sha256'] || !options['binary-version'] || !options.notices) {
    throw new Error('usage: stage.cjs --out DIR --manifest-sha256 HEX --binary-version V --notices FILE');
  }
  if (!/^[0-9a-f]{64}$/.test(options['manifest-sha256'])) {
    throw new Error('--manifest-sha256 must be 64 lowercase hex digits');
  }
  return options;
}

/** The files `files` in package.json names, as they exist in the arm (generated ones aside). */
function shippedFiles(manifest, root = ROOT) {
  const found = [];
  for (const pattern of manifest.files) {
    if (GENERATED.has(pattern)) {
      continue;
    }
    if (pattern === 'out/*.js') {
      const names = fs.readdirSync(path.join(root, 'out')).filter(name => name.endsWith('.js')).sort();
      if (names.length === 0) {
        throw new Error('out/ holds no compiled extension; run npm run build first');
      }
      found.push(...names.map(name => `out/${name}`));
    } else if (/[*?[]/.test(pattern)) {
      throw new Error(`stage.cjs does not expand the pattern ${pattern}`);
    } else {
      found.push(pattern);
    }
  }
  return found;
}

function releaseManifest(manifest) {
  for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies', 'bundledDependencies', 'bundleDependencies']) {
    const declared = manifest[field];
    if (declared === true || (declared && Object.keys(declared).length)) {
      throw new Error(`Cannot stage runtime dependencies (${field}) without packaging and inventorying them`);
    }
  }
  const copy = { ...manifest };
  for (const field of DEVELOPMENT_FIELDS) {
    delete copy[field];
  }
  return copy;
}

function write(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, data, { flag: 'wx' });
}

function stage(options, root = ROOT) {
  const out = path.resolve(options.out);
  fs.mkdirSync(out); // fails when it exists
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  for (const relative of shippedFiles(manifest, root)) {
    const source = path.join(root, relative);
    const info = fs.lstatSync(source);
    if (!info.isFile()) {
      throw new Error(`${relative} is not a regular file`);
    }
    write(path.join(out, relative), fs.readFileSync(source));
  }
  write(path.join(out, 'package.json'), `${JSON.stringify(releaseManifest(manifest), null, 2)}\n`);
  write(path.join(out, 'guardtrellis-binary.json'),
    `${JSON.stringify({ manifest_sha256: options['manifest-sha256'], version: options['binary-version'] })}\n`);
  write(path.join(out, 'ThirdPartyNotices.txt'), fs.readFileSync(options.notices));
  return out;
}

module.exports = { parse, releaseManifest, shippedFiles, stage };

if (require.main === module) {
  try {
    console.log(stage(parse(process.argv.slice(2))));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
