'use strict';
// Packaging fixture: finds the embedded binary the way the VS Code arm will.
const path = require('node:path');
exports.binaryPath = (context) =>
  path.join(context.extensionPath, 'bin', 'guardtrellis', process.platform === 'win32' ? 'guardtrellis.exe' : 'guardtrellis');
exports.activate = () => {};
exports.deactivate = () => {};
