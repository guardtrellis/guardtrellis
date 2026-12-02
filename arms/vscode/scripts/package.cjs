const { createHash } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { createVSIX, listFiles, PackageManager } = require('@vscode/vsce');
const manifest = require('../package.json');

const root = path.resolve(__dirname, '..');
const releaseFiles = [
  'README.md', 'CHANGELOG.md', 'LICENSE.txt', 'NOTICE', 'PRIVACY.md', 'SUPPORT.md',
  'assets/icon.png', 'requirements/runtime.txt', 'runtime/policy.py',
  'out/extension.js', 'out/policy.js', 'out/runtime.js',
];

async function main(args) {
  const review = args.length === 1 && args[0] === '--review';
  const publisherOverride = args.length === 2 && args[0] === '--publisher';
  if (args.length && !review && !publisherOverride) {
    throw new Error('Usage: package:review or package:release [-- --publisher <manifest-publisher>]');
  }
  if (!review && (manifest.publisher === 'guardtrellis-review' ||
    (publisherOverride && args[1] !== manifest.publisher))) {
    throw new Error('Use the confirmed Marketplace publisher ID in package.json.');
  }

  const staging = await fs.mkdtemp(path.join(os.tmpdir(), 'guardtrellis-package-'));
  const dist = path.join(root, 'dist');
  const artifactName = `${manifest.name}-${manifest.version}${review ? '-review' : ''}.vsix`;
  const packagePath = path.join(staging, artifactName);
  try {
    const extensionManifest = { ...manifest, files: releaseFiles };
    delete extensionManifest.scripts;
    delete extensionManifest.devDependencies;
    delete extensionManifest.private;
    if (review) {
      extensionManifest.publisher = 'guardtrellis-review';
    }
    await fs.writeFile(path.join(staging, 'package.json'), JSON.stringify(extensionManifest, null, 2) + '\n');
    for (const relative of releaseFiles) {
      const target = path.join(staging, relative);
      await fs.mkdir(path.dirname(target), { recursive: true });
      await fs.copyFile(path.join(root, relative), target);
    }
    const files = await listFiles({ cwd: staging, packageManager: PackageManager.None });
    const expected = new Set(['package.json', ...releaseFiles]);
    if (files.length !== expected.size || files.some(file => !expected.has(file.replaceAll('\\', '/')))) {
      throw new Error(`Unexpected VSIX inventory: ${files.join(', ')}`);
    }
    await createVSIX({
      cwd: staging,
      packagePath,
      preRelease: true,
      dependencies: false,
      allowMissingRepository: true,
    });

    const digest = createHash('sha256').update(await fs.readFile(packagePath)).digest('hex');
    await fs.mkdir(dist, { recursive: true });
    await fs.copyFile(packagePath, path.join(dist, artifactName));
    await fs.writeFile(path.join(dist, `${artifactName}.sha256`), `${digest}  ${artifactName}\n`);
    console.log(`dist/${artifactName}\nSHA-256 ${digest}`);
  } finally {
    await fs.rm(staging, { recursive: true, force: true });
  }
}

main(process.argv.slice(2)).catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
