'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const test = require('node:test');

for (const [label, filename] of [
  ['persistent tool distribution cache', 'nosh-tool-cache.test.py'],
  ['host settings and policy preservation', 'nosh-setup-host.test.py'],
  ['explicit workspace reset and preserved policy evidence', 'nosh-workspace-reset.test.py'],
  ['host discovery', 'nosh-host-status.test.py'],
  ['portable settings and CI', 'nosh-setup-portable.test.py'],
  ['project configuration and policy transfers', 'nosh-setup-transfers.test.py'],
  ['personal defaults and DEV sessions', 'nosh-personal-defaults.test.py'],
  ['Bash startup and scoped aliases', 'nosh-bash-session.test.py'],
  ['project model and atomic persistence', 'nosh-setup-model.test.py'],
  ['Docker discovery and command planning', 'nosh-setup-docker.test.py'],
  ['Dockerfile image feature metadata', 'nosh-image-metadata.test.py'],
  ['project feature builds', 'nosh-setup-feature-build.test.py'],
  ['reusable image inheritance and build publication', 'nosh-image-graph.test.py'],
  ['source binding', 'nosh-setup-state.test.py'],
  ['interactive source adoption', 'nosh-setup-adoption.test.py'],
  ['immutable policy library', 'nosh-setup-policy-library.test.py'],
  ['policy and export workflows', 'nosh-setup-workflow.test.py'],
  ['network review model binding', 'nosh-setup-network-binding.test.py'],
  ['action sequencing and build outputs', 'nosh-setup-actions.test.py'],
  ['batch output and cancellation', 'nosh-setup-batch.test.py'],
  ['bounded setup message history', 'nosh-setup-message-history.test.py'],
  ['Guard policy startup and recovery', 'nosh-setup-admission.test.py'],
  ['container image input suggestions', 'nosh-setup-container-image.test.py'],
  ['isolated BUILD command observation', 'nosh-setup-build-observe.test.py'],
  ['web host authorization and container boundary', 'nosh-setup-web-host.test.py'],
  ['web setup operations and PTY jobs', 'nosh-setup-web-backend.test.py'],
  ['web review snapshots and output bindings', 'nosh-setup-web-reviews.test.py'],
]) {
  test(`setup ${label}`, (t) => {
    const result = spawnSync('python3', ['-B', path.join(__dirname, filename)], {
      encoding: 'utf8',
      timeout: 60000,
    });
    assert.equal(result.error, undefined, result.error?.message);
    assert.equal(result.status, 0, result.stdout + result.stderr);
  });
}
