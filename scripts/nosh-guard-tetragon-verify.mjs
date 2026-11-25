#!/usr/bin/env node

import { pathToFileURL } from 'node:url';
import { main } from '../lib/guardd/cli/tetragon-verify.mjs';
export * from '../lib/guardd/cli/tetragon-verify.mjs';

const invokedPath = process.argv[1]
  ? pathToFileURL(process.argv[1]).href
  : null;
if (invokedPath === import.meta.url) {
  process.exitCode = await main();
}
