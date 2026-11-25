#!/usr/bin/env node

import { runCall } from '../lib/mcp/cli.js';

await runCall({ sseOnly: true });
process.exit(process.exitCode ?? 0);
