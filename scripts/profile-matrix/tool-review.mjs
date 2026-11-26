// Runs in a pinned local tooling container, against synthetic history only.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { pathToFileURL } from 'node:url';

const appRoot = process.env.NOSH_MATRIX_APP_ROOT || '/app';
const { INPUT_FILES, loadSnapshot, saveDocument, proposalDigest } = await import(
  pathToFileURL(`${appRoot}/policy-review/modules/tool-review/storage.js`));
const { LIMITATIONS } = await import(pathToFileURL(`${appRoot}/policy-review/modules/tool-review/environment.js`));

const [report, workspace, mode] = process.argv.slice(2);
assert.ok(['read-only', 'implementation'].includes(mode));
process.env.NOTTY_TOOL_REVIEW_INPUT_DIR = report;
process.env.NOTTY_TOOL_REVIEW_OUTPUT_DIR = `${report}/review`;
await fs.mkdir(`${report}/review`, { recursive: true, mode: 0o700 });
const hashes = [];
for (const name of INPUT_FILES) {
  const bytes = await fs.readFile(`${report}/${name}`);
  hashes.push(`${name}\0${crypto.createHash('sha256').update(bytes).digest('hex')}\n`);
}
const snapshotDigest = `sha256:${crypto.createHash('sha256').update(hashes.join('')).digest('hex')}`;
const snapshot = await loadSnapshot({ snapshotDigest });
assert.ok(snapshot.complete && snapshot.groups.length > 0, 'synthetic audit must be complete and nonempty');
await saveDocument('proposal.json', {
  kind: 'NoshToolReviewProposal', schemaVersion: 2, enforcing: false, snapshotDigest,
  reviewer: 'disposable-profile-matrix', acknowledged: true, completedAt: new Date().toISOString(),
  decisions: Object.fromEntries(snapshot.groups.map(group => [group.id,
    { choice: 'expected', note: 'Synthetic test input; never execute this historical request.' }])),
}, snapshot);
const receipt = await saveDocument('environment-policy.json', {
  kind: 'NoshEnvironmentPolicy', schemaVersion: 1, snapshotDigest,
  proposalDigest: await proposalDigest(snapshot), workspace, workload: 'dev',
  allowImplementation: mode === 'implementation', defaultMode: 'read-only', policyReadOnly: true,
  toolSelectionsInformational: true, limitations: LIMITATIONS, reviewer: 'disposable-profile-matrix',
  acknowledged: true, approvedAt: new Date().toISOString(),
}, snapshot);
console.log(JSON.stringify(receipt));
