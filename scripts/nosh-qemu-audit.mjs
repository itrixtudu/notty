#!/usr/bin/env node

import { pathToFileURL } from 'node:url';
import { main } from '../lib/guardd/cli/qemu-audit.mjs';
export * from '../lib/guardd/cli/qemu-audit.mjs';

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().then((status) => {
    process.exitCode = status;
  }).catch((error) => {
    process.stderr.write(`nosh qemu audit: ${error.message}\n`);
    process.exitCode = 1;
  });
}
