#!/usr/bin/env node

import { runList } from '../lib/mcp/cli.js';

await runList();
process.exit(process.exitCode ?? 0);
