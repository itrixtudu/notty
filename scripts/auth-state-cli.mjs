#!/usr/bin/env node

import fs from 'node:fs';
import path from 'node:path';
import { AuthStateDatabase, closeAuthState } from '../lib/authState.js';
import { createSpawnOtp, getSpawnOtpDashboard } from '../lib/mcpSpawnOtp.js';
import { readBasicCredential, readServiceDocument, readServiceRuntime, rotateBasicCredential,
  serviceAuthEnvironment, writeServiceDocument } from '../lib/serviceCredentials.js';

function usage() {
  process.stderr.write('Usage: node /app/scripts/auth-state-cli.mjs init|status --json|reset|otp|basic rotate\n');
}

function guardEnabled() {
  return ['1', 'true', 'yes', 'on'].includes(String(process.env.NOTTY_GUARD_MTLS || '').toLowerCase());
}

function selectedNotty({ optional = false } = {}) {
  if (!process.env.NOTTY_SERVICE_STATE_DIR) return true;
  const runtime = readServiceDocument('runtime.json', process.env, { optional });
  if (!runtime && optional) return null;
  if (runtime.schemaVersion !== 1 || runtime.pairId !== process.env.NOSH_PAIR_ID
    || !Array.isArray(runtime.selectedServices) || !runtime.selectedServices.length
    || new Set(runtime.selectedServices).size !== runtime.selectedServices.length
    || runtime.selectedServices.some(name => !['collab', 'notty-mcp'].includes(name))) {
    throw new Error('Service selection does not match this runtime pair');
  }
  return runtime.selectedServices.includes('notty-mcp');
}

async function awaitServiceSelection() {
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline) {
    const selected = selectedNotty({ optional: true });
    if (selected !== null) return selected;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error('Service supervisor has not registered the selected services');
}

function showOtp() {
  if (!selectedNotty()) throw new Error('Notty MCP is not selected for this pair');
  if (guardEnabled()) throw new Error('Guard spawn OTPs must be issued through the mTLS gateway');
  const otp = createSpawnOtp({ source: 'operator-cli' });
  process.stdout.write(`Spawn OTP (shown once): ${otp.value}\nOTP record: ${otp.uuid}\n`);
}

function showBasic() {
  if (!selectedNotty()) throw new Error('Notty MCP is not selected for this pair');
  if (guardEnabled()) throw new Error('Guard uses mTLS rather than Basic authentication');
  const credential = rotateBasicCredential();
  process.stdout.write(`Basic username: ${credential.username}\nBasic password (shown once): ${credential.password}\n`);
}

function status() {
  const runtime = readServiceRuntime();
  const notty = selectedNotty();
  const basic = readBasicCredential();
  const initialized = readServiceDocument('auth-initialized.json', process.env, { optional: true });
  if (initialized && (initialized.schemaVersion !== 1 || !Number.isSafeInteger(initialized.initializedAt)
    || typeof initialized.nottyInitialized !== 'boolean')) {
    throw new Error('Invalid service authentication initialization state');
  }
  const authInitialized = Boolean(initialized);
  // A read-only status request must not create an auth database or issue OTPs.
  const spawnOtp = fs.existsSync(path.join(process.env.NOTTY_AUTH_STATE_DIR, 'auth.sqlite3'))
    ? getSpawnOtpDashboard()
    : { enabled: notty, totalCount: 0, availableCount: 0, usedCount: 0,
      expiredCount: 0, revokedCount: 0, otps: [], defaultTtlSeconds: 3600 };
  return { ...runtime, auth: { initialized: authInitialized,
    basic: { enabled: notty && !guardEnabled(), configured: Boolean(basic), username: basic?.username || null },
    oauthEnabled: notty && !guardEnabled(), guardMtls: notty && guardEnabled(), spawnOtp } };
}

const [command, ...extraArguments] = process.argv.slice(2);
try {
  const isolated = Boolean(process.env.NOTTY_SERVICE_STATE_DIR);
  if (isolated) {
    const environment = serviceAuthEnvironment(process.env, { create: command !== 'status' });
    process.env.NOTTY_AUTH_STATE_DIR = environment.NOTTY_AUTH_STATE_DIR;
    process.env.NOTTY_MCP_SPAWN_OTP_ENABLED = environment.NOTTY_MCP_SPAWN_OTP_ENABLED;
    process.env.NOTTY_MCP_SPAWN_OTP_TTL_SECONDS = environment.NOTTY_MCP_SPAWN_OTP_TTL_SECONDS;
  }
  if (command === 'init' && extraArguments.length === 0 && isolated) {
    const notty = await awaitServiceSelection();
    const initialized = readServiceDocument('auth-initialized.json', process.env, { optional: true });
    if (initialized) {
      if (initialized.schemaVersion !== 1 || !Number.isSafeInteger(initialized.initializedAt)
        || typeof initialized.nottyInitialized !== 'boolean'
        || (notty && initialized.nottyInitialized && !guardEnabled() && !readBasicCredential())) {
        throw new Error('Invalid service authentication initialization state');
      }
    }
    if (!initialized || (notty && !initialized.nottyInitialized)) {
      if (notty && !guardEnabled()) {
        if (!readBasicCredential()) showBasic();
        showOtp();
      }
      writeServiceDocument('auth-initialized.json', { schemaVersion: 1, initializedAt: Date.now(), nottyInitialized: notty });
    } else {
      process.stdout.write('Service authentication is already initialized; use an explicit rotation or OTP command.\n');
    }
  } else if (command === 'status' && extraArguments.length === 1 && extraArguments[0] === '--json' && isolated) {
    const details = status();
    process.stdout.write(`${JSON.stringify(details)}\n`);
    if (details.services.some(service => service.status !== 'running')) process.exitCode = 1;
  } else if (command === 'basic' && extraArguments.length === 1 && extraArguments[0] === 'rotate' && isolated) {
    showBasic();
  } else if (command === 'otp' && extraArguments.length === 0) {
    showOtp();
  } else if (command === 'reset' && extraArguments.length === 0) {
    const state = new AuthStateDatabase();
    try {
      const result = state.reset();
      process.stdout.write(`Reset Notty auth state for workspace ${result.workspaceId} at ${new Date(result.resetAt).toISOString()}\n`);
    } finally { state.close(); }
  } else {
    usage();
    process.exitCode = 2;
  }
} catch (error) {
  process.stderr.write(`Unable to manage Notty auth state: ${error.message}\n`);
  process.exitCode = 1;
} finally {
  closeAuthState();
}
