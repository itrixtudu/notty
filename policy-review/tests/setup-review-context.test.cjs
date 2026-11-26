const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');

test('concurrent setup reviews keep storage contexts isolated and reject untrusted selection', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'nosh-review-context-'));
  const origin = 'http://127.0.0.1:43210';
  const previous = { root: process.env.NOSH_SETUP_SESSION_DIR, origin: process.env.NOSH_SETUP_ORIGIN };
  process.env.NOSH_SETUP_SESSION_DIR = root;
  process.env.NOSH_SETUP_ORIGIN = origin;
  t.after(async () => {
    for (const [name, value] of [['NOSH_SETUP_SESSION_DIR', previous.root], ['NOSH_SETUP_ORIGIN', previous.origin]]) {
      if (value === undefined) delete process.env[name]; else process.env[name] = value;
    }
    await fs.rm(root, { recursive: true, force: true });
  });
  const { withReviewContext, reviewEnvironment } = await import('../modules/setup/reviewContext.js');
  const { saveReviewFile, readSavedReview } = await import('../modules/policy-review/sessionStorage.js');
  const ids = ['a'.repeat(64), 'b'.repeat(64)];
  const request = id => ({ query: { session: id }, headers: { host: '127.0.0.1:43210', 'x-nosh-setup-authenticated': '1' } });
  for (const id of ids) {
    await fs.mkdir(path.join(root, id), { mode: 0o700 });
    await fs.mkdir(path.join(root, id, 'output'), { mode: 0o700 });
    await fs.writeFile(path.join(root, id, 'context.json'), JSON.stringify({ schemaVersion: 1, id, kind: 'network', digest: 'sha256:' + id }), { mode: 0o600 });
  }
  await Promise.all(ids.map((id, index) => withReviewContext(request(id), async () => {
    await new Promise(resolve => setTimeout(resolve, 10 * (1 - index)));
    assert.equal(reviewEnvironment().NOTTY_POLICY_REVIEW_DECISIONS_DIR, path.join(root, id, 'output'));
    await saveReviewFile('draft.json', { id }, null);
    await new Promise(resolve => setTimeout(resolve, 10 * index));
    assert.deepEqual(await readSavedReview('draft.json'), { id });
  })));
  for (const id of ids) assert.deepEqual(JSON.parse(await fs.readFile(path.join(root, id, 'output', 'draft.json'))), { id });
  await assert.rejects(withReviewContext(request('../escape'), async () => {}), /Select/);
  await assert.rejects(withReviewContext({ ...request(ids[0]), headers: { host: '127.0.0.1:43210' } }, async () => {}), /authenticated/);
  await assert.rejects(withReviewContext({ ...request(ids[0]), headers: { ...request(ids[0]).headers, origin: 'https://evil.example' } }, async () => {}), /authenticated/);
  await fs.rename(path.join(root, ids[0]), path.join(root, 'moved'));
  await fs.symlink(path.join(root, 'moved'), path.join(root, ids[0]));
  await assert.rejects(withReviewContext(request(ids[0]), async () => {}), /private/);
});
