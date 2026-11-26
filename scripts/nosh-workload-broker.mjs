#!/usr/bin/env node
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { createWorkloadBroker } from '../lib/workloadBroker.cjs';
import { sanitizeChildEnvironment } from '../lib/childEnvironment.cjs';

const [flag, socketPath, separator, ...command] = process.argv.slice(2);
if (flag !== '--socket' || separator !== '--') {
  console.error('Usage: nosh-workload-broker --socket PATH -- [workload command ...]');
  process.exitCode = 2;
} else {
  let broker;
  let child;
  let stopped = false;
  const stop = async code => {
    if (stopped) return;
    stopped = true;
    child?.kill('SIGTERM');
    const timer = setTimeout(() => { child?.kill('SIGKILL'); process.exit(code); }, 3000);
    timer.unref();
    await broker?.close();
    process.exitCode = code;
  };
  process.on('SIGTERM', () => void stop(143));
  process.on('SIGINT', () => { if (!child) void stop(130); });
  try {
    broker = await createWorkloadBroker({ socketPath });
    const marker = process.env.NOSH_PAIR_READY_FILE || '/run/notty-client/ready.json';
    if (process.env.NOSH_PAIR_ID) {
      const deadline = Date.now() + 60000;
      let ready = false;
      while (!stopped && Date.now() < deadline) {
        try {
          const state = JSON.parse(fs.readFileSync(marker, 'utf8'));
          if (state.pairId === process.env.NOSH_PAIR_ID && state.ready === true) { ready = true; break; }
        } catch (error) { if (error.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error; }
        await new Promise(resolve => setTimeout(resolve, 100));
      }
      if (!ready) throw new Error('service pair did not become ready');
    }
    if (!stopped && command.length) {
      child = spawn(command[0], command.slice(1), { stdio: 'inherit', env: sanitizeChildEnvironment(process.env) });
      child.once('error', error => { console.error(error.message); void stop(1); });
      child.once('exit', (code, signal) => void stop(code ?? (signal === 'SIGINT' ? 130 : 143)));
    }
  } catch (error) {
    console.error(`nosh workload broker: ${error.message}`);
    await stop(1);
  }
}
