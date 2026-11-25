#!/usr/bin/env node

import { pathToFileURL } from 'node:url';
import { main } from '../lib/guardd/cli/egress-gateway.mjs';
export * from '../lib/guardd/cli/egress-gateway.mjs';

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    process.stderr.write(`nosh-guard-egress: ${error.stack || error.message}\n`);
    process.exitCode = 1;
  });
}
