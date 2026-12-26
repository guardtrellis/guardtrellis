// Download in a separate process. On Linux a failed stream in test-electron can
// leave tar waiting for EOF even when a retry has already finished successfully.
'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');
const { downloadAndUnzipVSCode } = require('@vscode/test-electron');

async function download() {
  const executable = await downloadAndUnzipVSCode({
    version: process.env.VSCODE_VERSION || '1.148.0',
  });
  if (!path.isAbsolute(executable)) throw new Error('Expected an absolute VS Code path.');
  await fs.writeFile(process.argv[2], executable, { flag: 'wx', mode: 0o600 });
}

download().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
}).finally(() => {
  // Allow normal exit and log flushing. If a reader survives, close the helper's
  // pipes only after download and handoff have settled. The test host runs later.
  setTimeout(() => {
    console.warn('VS Code download settled with handles still open. Closing the downloader.');
    process.exit(process.exitCode ?? 0);
  }, 1_000).unref();
});
