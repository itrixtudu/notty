#!/usr/bin/env node

import { pathToFileURL } from 'node:url';
import { main } from '../lib/guardd/cli/gateway.mjs';
export * from '../lib/guardd/cli/gateway.mjs';

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main()
    .then((status) => {
      process.exitCode = status;
    })
    .catch((error) => {
      process.stderr.write(`nosh-gateway: ${error.message}\n`);
      if (process.env.NOSH_GATEWAY_DEBUG === '1') {
        process.stderr.write(`${error.stack}\n`);
      }
      process.exitCode = 1;
    });
}
