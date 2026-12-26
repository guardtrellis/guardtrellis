#!/usr/bin/env node
// Third-party notices for everything the bundled binary carries, generated from the binary
// build's SBOM (packaging/sbom/gt_sbom.py binary):
//
//   node scripts/third-party-notices.cjs --sbom FILE --site-packages DIR --python-license FILE \
//     --native-licenses DIR --out FILE
//
// - every PyPI component (pkg:pypi/<name>@<version>): the licence files in its .dist-info
//   folder in the build environment (licenses/ per PEP 639, or LICENSE, COPYING, NOTICE and
//   AUTHORS files), for exactly that version;
// - CPython (pkg:generic/cpython): the interpreter's LICENSE.txt, given by --python-license;
// - native libraries (pkg:generic/<name>: OpenSSL, libffi, libgcc_s...): <name>.txt in
//   --native-licenses (packaging/sbom/licenses/, one per entry of gt_sbom.py's NATIVE).
// A component without a notice, a version that differs from the environment's, or a
// component of another kind fails the run: the VSIX never ships with a notice missing.
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const LICENSE_FILE = /^(LICEN[CS]E|COPYING|NOTICE|AUTHORS)(\..*|-.*)?$/i;

function parse(args) {
  const options = {};
  for (let index = 0; index < args.length; index += 2) {
    const [name, value] = [args[index], args[index + 1]];
    if (!['--sbom', '--site-packages', '--python-license', '--native-licenses', '--out'].includes(name) || value === undefined) {
      throw new Error('usage: third-party-notices.cjs --sbom FILE --site-packages DIR --python-license FILE --native-licenses DIR --out FILE');
    }
    options[name.slice(2)] = value;
  }
  for (const required of ['sbom', 'site-packages', 'python-license', 'native-licenses', 'out']) {
    if (!options[required]) {
      throw new Error(`--${required} is required`);
    }
  }
  return options;
}

function normalize(name) {
  return name.toLowerCase().replace(/[-_.]+/g, '_');
}

function files(directory) {
  const found = [];
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      found.push(...files(full));
    } else if (entry.isFile()) {
      found.push(full);
    }
  }
  return found.sort();
}

/** The licence files of one installed distribution, or an error naming what is missing. */
function licenceFiles(sitePackages, name, version) {
  const wanted = `${normalize(name)}-${version}.dist-info`;
  const folder = fs.readdirSync(sitePackages).find(entry => {
    const match = /^(.+)-([^-]+)\.dist-info$/.exec(entry);
    return match && `${normalize(match[1])}-${match[2]}.dist-info` === wanted;
  });
  if (!folder) {
    throw new Error(`${name} ${version} is not installed in ${sitePackages} (no ${wanted})`);
  }
  const root = path.join(sitePackages, folder);
  const licenses = path.join(root, 'licenses');
  const found = fs.existsSync(licenses)
    ? files(licenses)
    : fs.readdirSync(root).filter(entry => LICENSE_FILE.test(entry)).map(entry => path.join(root, entry));
  if (found.length === 0) {
    throw new Error(`${name} ${version} has no licence file in ${folder}`);
  }
  return found;
}

function section(title, texts) {
  const rule = '='.repeat(78);
  return [rule, title, rule, '', ...texts.map(text => `${text.replace(/\s+$/, '')}\n`)].join('\n');
}

function notices(options) {
  const sbom = JSON.parse(fs.readFileSync(options.sbom, 'utf8'));
  const components = [...(sbom.components ?? [])].sort((a, b) => String(a.name).localeCompare(String(b.name)));
  if (components.length === 0) {
    throw new Error('the SBOM lists no components');
  }
  const parts = [
    'Third-party software in the bundled guardtrellis binary (bin/guardtrellis/)',
    '',
    'The platform-specific GuardTrellis extension includes the standalone guardtrellis binary, a',
    'PyInstaller build of the GuardTrellis Python package (Apache-2.0, see LICENSE.txt). It contains',
    'the software listed below. Each component has its own licence. The notices include',
    'licence texts or references to the applicable terms.',
    '',
  ];
  for (const component of components) {
    const purl = String(component.purl ?? '');
    const title = `${component.name} ${component.version} (${purl})`;
    const native = /^pkg:generic\/([a-z0-9][a-z0-9-]*)$/.exec(purl);
    if (purl.startsWith('pkg:pypi/')) {
      const texts = licenceFiles(options['site-packages'], component.name, component.version)
        .map(file => fs.readFileSync(file, 'utf8'));
      parts.push(section(title, texts));
    } else if (purl.startsWith('pkg:generic/cpython@')) {
      parts.push(section(title, [fs.readFileSync(options['python-license'], 'utf8')]));
    } else if (native && native[1] === component.name) {
      const file = path.join(options['native-licenses'] ?? '', `${native[1]}.txt`);
      if (!options['native-licenses'] || !fs.existsSync(file)) {
        throw new Error(`no licence text for ${component.name} (${file})`);
      }
      const licence = (component.licenses ?? []).map(item => item.expression ?? item.license?.id ?? item.license?.name)
        .filter(Boolean).join(' AND ');
      parts.push(section(`${component.name} (${purl}${licence ? `, ${licence}` : ''})`, [fs.readFileSync(file, 'utf8')]));
    } else {
      throw new Error(`no licence source for ${title}`);
    }
  }
  return `${parts.join('\n')}\n`;
}

module.exports = { licenceFiles, notices, parse };

if (require.main === module) {
  try {
    const options = parse(process.argv.slice(2));
    fs.writeFileSync(options.out, notices(options), { flag: 'wx' });
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
