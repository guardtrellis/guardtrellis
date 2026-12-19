// The protocol types are generated from docs/spec/protocol-v1.schema.json and must match it.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const { test } = require('node:test');
const { lf, render, SCHEMA, OUTPUT } = require('../../scripts/generate-protocol-types.cjs');
const generated = require('../../out/protocol.generated.js');

const schemaText = fs.readFileSync(SCHEMA, 'utf8');
const schema = JSON.parse(schemaText);

test('the committed types are what the generator makes from the schema today', () => {
  assert.equal(lf(fs.readFileSync(OUTPUT, 'utf8')), render(schemaText));
});

test('the generated file is marked @generated in its first lines', () => {
  const head = fs.readFileSync(OUTPUT, 'utf8').split('\n').slice(0, 5).join('\n');
  assert.match(head, /@generated/);
});

test('generated constants equal the schema enums, keys and limits', () => {
  const { request, finding, response } = schema.$defs;
  assert.equal(generated.PROTOCOL_VERSION, response.properties.version.const);
  assert.deepEqual([...generated.STAGES], request.properties.stage.enum);
  assert.deepEqual([...generated.PROFILES], request.properties.profile.enum);
  assert.deepEqual([...generated.ACTIONS], response.properties.action.enum);
  assert.deepEqual([...generated.REQUEST_KEYS], Object.keys(request.properties));
  assert.deepEqual([...generated.REQUIRED_REQUEST_KEYS], request.required);
  assert.deepEqual([...generated.RESPONSE_KEYS], Object.keys(response.properties));
  assert.deepEqual([...generated.REQUIRED_RESPONSE_KEYS], response.required);
  assert.deepEqual([...generated.FINDING_KEYS], Object.keys(finding.properties));
  assert.equal(generated.FINDING_CODE_PATTERN, finding.properties.code.pattern);
  assert.equal(generated.SDK_VERSION_PATTERN, response.properties.sdkVersion.pattern);
  assert.equal(generated.LIMITS.textMaxLength, request.properties.text.maxLength);
  assert.equal(generated.LIMITS.literalsMaxItems, request.properties.literals.maxItems);
  assert.equal(generated.LIMITS.findingsMaxItems, response.properties.findings.maxItems);
  assert.equal(generated.LIMITS.responseTextMaxLength, response.properties.text.maxLength);
  assert.equal(generated.INCOMPLETE_CODE_PATTERN, schema.$defs.incompleteCode.pattern);
});

test('a schema change is detected: the generator output moves with it', () => {
  const changed = JSON.parse(schemaText);
  changed.$defs.request.properties.stage.enum.push('fictional_stage');
  assert.notEqual(render(JSON.stringify(changed, null, 2)), render(schemaText));
  assert.match(render(JSON.stringify(changed, null, 2)), /"fictional_stage"/);
});

test('the generator refuses a schema it cannot read faithfully', () => {
  const open = JSON.parse(schemaText);
  open.$defs.response.additionalProperties = true;
  assert.throws(() => render(JSON.stringify(open)), /closed object/);
  const wrongVersion = JSON.parse(schemaText);
  wrongVersion.$defs.response.properties.version.const = 2;
  assert.throws(() => render(JSON.stringify(wrongVersion)), /constant 1/);
});

test('CRLF checkouts hash and compare the same as LF ones', () => {
  // lf first: on a CRLF checkout (Windows) schemaText already has CRLF.
  assert.equal(render(lf(schemaText).replace(/\n/g, '\r\n')), render(schemaText));
});
