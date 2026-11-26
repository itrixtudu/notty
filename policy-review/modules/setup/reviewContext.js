import { AsyncLocalStorage } from 'node:async_hooks';
import fs, { constants } from 'node:fs/promises';
import path from 'node:path';

const contexts = new AsyncLocalStorage();
const identifier = /^[a-f0-9]{64}$/;

export const reviewEnvironment = () => contexts.getStore()?.environment || process.env;
export const setupReviewContext = () => contexts.getStore() || null;

async function privateDirectory(directory) {
  const stat = await fs.lstat(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== process.geteuid()
      || (stat.mode & 0o077) || await fs.realpath(directory) !== directory) {
    throw new Error('Review directory is not private and owned');
  }
}

export async function withReviewContext(request, callback) {
  const root = process.env.NOSH_SETUP_SESSION_DIR;
  if (!root) return callback();
  const id = request.query?.session || request.query?.id;
  if (typeof id !== 'string' || !identifier.test(id)) throw new Error('Select a setup review session');
  const origin = process.env.NOSH_SETUP_ORIGIN;
  if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(origin || '')
      || `http://${request.headers.host}` !== origin
      || request.headers['x-nosh-setup-authenticated'] !== '1'
      || (request.headers.origin && request.headers.origin !== origin)) {
    throw new Error('Open review through the authenticated setup service');
  }
  const directory = path.join(root, id);
  await privateDirectory(root);
  await privateDirectory(directory);
  const handle = await fs.open(path.join(directory, 'context.json'), constants.O_RDONLY | constants.O_NOFOLLOW);
  let context;
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.nlink !== 1 || stat.uid !== process.geteuid() || stat.mode & 0o077 || stat.size > 8192) {
      throw new Error('Invalid review context file');
    }
    context = JSON.parse(await handle.readFile('utf8'));
  } finally { await handle.close(); }
  if (context.schemaVersion !== 1 || context.id !== id || !['network', 'tools'].includes(context.kind)
      || !/^sha256:[a-f0-9]{64}$/.test(context.digest)) throw new Error('Invalid review context');
  const environment = {
    NOSH_SETUP_ORIGIN: origin,
    NOTTY_POLICY_REVIEW_SESSION_FILE: path.join(directory, 'session.json'),
    NOTTY_POLICY_REVIEW_GRAPH_FILE: path.join(directory, 'graph.json'),
    NOTTY_POLICY_REVIEW_DECISIONS_DIR: path.join(directory, 'output'),
    NOTTY_TOOL_REVIEW_SESSION_FILE: path.join(directory, 'session.json'),
    NOTTY_TOOL_REVIEW_INPUT_DIR: path.join(directory, 'input'),
    NOTTY_TOOL_REVIEW_OUTPUT_DIR: path.join(directory, 'output'),
  };
  return contexts.run({ ...context, directory, origin, environment }, callback);
}
