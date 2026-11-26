#!/usr/bin/env node

import { pathToFileURL } from 'node:url';
import { main } from '../lib/guardd/cli/audit-codex.mjs';
export * from '../lib/guardd/cli/audit-codex.mjs';

if (
  process.argv[1]
  && import.meta.url === pathToFileURL(process.argv[1]).href
) {
  main().catch((error) => {
    process.stderr.write(`nosh-audit-codex: ${error.message}\n`);
    process.exitCode = 2;
  });
}

