#!/usr/bin/env node

import { pathToFileURL } from 'node:url';
import { main } from '../lib/guardd/cli/audit-broker.mjs';
export * from '../lib/guardd/cli/audit-broker.mjs';

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    process.stderr.write(`nosh-audit-broker: ${error.message}\n`);
    process.exitCode = 2;
  });
}
