#!/usr/bin/env node

import { pathToFileURL } from 'node:url';
import { main, emitPreservedBuildBundleNotice } from '../lib/guardd/cli/guard.mjs';
import { emitGuardDiagnostic } from '../lib/guardd/diagnostics.js';
export * from '../lib/guardd/cli/guard.mjs';

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main()
    .then((status) => {
      process.exitCode = status;
    })
    .catch((error) => {
      emitPreservedBuildBundleNotice(error);
      emitGuardDiagnostic(error);
      if (process.env.NOSH_GUARD_DEBUG === '1') {
        process.stderr.write(`${error.stack}\n`);
      }
      process.exitCode = 1;
    });
}
