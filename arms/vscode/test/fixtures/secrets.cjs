// Fictional credential-shaped values that the tests send through the real guardtrellis binary
// to see them blocked. Each is made at run time from a fixed prefix and random characters, so
// no value is stored here; the prefixes are SDK secret formats, which is why this file is
// listed in tests/structure/duplication_allowlist.toml.
'use strict';

const { randomInt } = require('node:crypto');

const ALPHANUMERIC = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

function random(length, alphabet = ALPHANUMERIC) {
  let value = '';
  for (let index = 0; index < length; index++) {
    value += alphabet[randomInt(alphabet.length)];
  }
  return value;
}

/** A GitHub classic token shape, detected by default since SDK 0.1. */
function githubToken() {
  return 'ghp_' + random(36);
}

/** A PEM private key block with fictional content. */
function privateKey() {
  return '-----BEGIN PRIVATE KEY-----\nSYNTHETIC TEST DATA\n-----END PRIVATE KEY-----';
}

module.exports = { githubToken, privateKey };
