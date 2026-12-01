'use strict';
const assert = require('node:assert/strict');
const test = require('node:test');
const { spawnSync } = require('node:child_process');
require('./catalog.js');
require('./engine.js');

const rule = { Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::demo/reports/*' };
const analyze = (...Statement) => AccessLens.analyze({ Statement });

test('expands wildcards case-insensitively and preserves explicit deny statements', () => {
  const result = analyze({ ...rule, Action: 'S3:Get*' }, { ...rule, Effect: 'Deny' });
  assert.ok(result.allowed.includes('s3:getobject'));
  assert.ok(!result.allowed.includes('s3:putobject'));
  assert.ok(result.allowed.length > 20);
  assert.equal(result.statements[1].effect, 'Deny');
  assert.equal(result.score, 20);
});

test('finds blanket and sensitive grants and caps repeated risk', () => {
  const broad = { Effect: 'Allow', Action: '*:*', Resource: '*' };
  const result = analyze(broad, broad);
  assert.equal(result.score, 100);
  for (const code of ['admin', 'action', 'resource', 'iam', 'data']) {
    assert.ok(result.findings.some(finding => finding.code === code));
  }
});

test('handles inverse actions and rejects conflicting selectors', () => {
  const result = analyze({ Effect: 'Deny', NotAction: 's3:*', Resource: '*' });
  assert.ok(result.statements[0].actions.includes('iam:passrole'));
  assert.ok(!result.statements[0].actions.includes('s3:getobject'));
  assert.throws(() => analyze({ ...rule, NotAction: 's3:*' }), /cannot combine/);
});

test('detects resource, condition, and deny changes with identical Allow action names', () => {
  const baseline = analyze(rule);
  const revised = analyze(
    { ...rule, Resource: 'arn:aws:s3:::demo/private/*', Condition: { Bool: { 'aws:SecureTransport': 'true' } } },
    { ...rule, Effect: 'Deny' },
  );
  const diff = AccessLens.compare(baseline, revised);
  assert.deepEqual(diff.added, []);
  assert.deepEqual(diff.removed, []);
  assert.equal(diff.addedRules.length, 2);
  assert.equal(diff.removedRules.length, 1);
  assert.deepEqual(AccessLens.compare(baseline, analyze({ ...rule, Action: ['S3:GETOBJECT'], Sid: 'Renamed' })).addedRules, []);
});

test('CLI has stable exit codes for pass, gate, and errors', () => {
  const run = (...args) => spawnSync(process.execPath, ['cli.cjs', ...args], { cwd: __dirname, encoding: 'utf8' });
  const file = 'policies/scoped-storage.json';
  const pass = run(file, '--fail-at', '50', '--json');
  assert.equal(pass.status, 0, pass.stderr);
  assert.equal(JSON.parse(pass.stdout).score, 0);
  assert.equal(run(file, '--fail-at', '0').status, 1);
  assert.equal(run(file, '--fail-at', '101').status, 2);
});
