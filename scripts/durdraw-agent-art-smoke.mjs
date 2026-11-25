#!/usr/bin/env node

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { main } from './smoke/durdraw-agent-art-smoke.mjs';
export * from './smoke/durdraw-agent-art-smoke.mjs';

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main();
}
