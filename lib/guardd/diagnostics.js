import { closeSync, constants, fstatSync, openSync, writeSync } from 'node:fs';

import { sanitizeDockerRuntimeLogTail } from './docker-client.js';

const MAX_SINK_BYTES = 64 * 1024;

function safeText(value) {
  const redacted = sanitizeDockerRuntimeLogTail(String(value), { maxBytes: 4096 })?.text || '';
  return redacted.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu,
    (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

// This object may cross the daemon socket. Never copy arbitrary error properties.
export function sanitizeLaunchDiagnostic(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  if (typeof value.summary !== 'string' || typeof value.why !== 'string'
      || typeof value.expected !== 'string') return undefined;
  const lines = (items) => Array.isArray(items)
    ? items.filter((item) => typeof item === 'string').slice(0, 24).map(safeText) : [];
  return {
    summary: safeText(value.summary),
    found: lines(value.found),
    why: safeText(value.why),
    next_steps: lines(value.next_steps),
    expected: safeText(value.expected),
    ...(typeof value.stage === 'string' ? { stage: safeText(value.stage) } : {}),
  };
}

export function guardLaunchDiagnostic(error) {
  const document = error?.document?.error || {};
  const supplied = sanitizeLaunchDiagnostic(error?.diagnostic || document.diagnostic);
  if (supplied) return supplied;
  const found = [];
  const code = error?.code || document.code;
  if (code) found.push(`Guard error code: ${code}`);
  for (const field of ['runId', 'containerId']) {
    const value = error?.[field] ?? document[field];
    if (typeof value === 'string') found.push(`${field}: ${value}`);
  }
  const state = error?.runtimeState || document.runtimeState;
  if (state && typeof state === 'object') {
    for (const key of ['ExitCode', 'OOMKilled', 'Dead', 'Error', 'StartedAt', 'FinishedAt']) {
      if (['string', 'boolean', 'number'].includes(typeof state[key])) found.push(`${key}: ${state[key]}`);
    }
  }
  const removed = error?.containerRemoved ?? document.containerRemoved;
  if (typeof removed === 'boolean') found.push(`Container removed: ${removed}`);
  const logs = sanitizeDockerRuntimeLogTail(error?.runtimeLogTail || document.runtimeLogTail);
  if (logs?.text) found.push(`Retained runtime log${logs.truncated ? ' (truncated)' : ''}: ${logs.text}`);
  const health = error?.health || document.health;
  for (const [name, check] of Object.entries(health?.checks || {})) {
    if (check?.ok === false) {
      found.push(`Failed check ${name}: ${check.detail || check.error || check.path || 'unavailable'}`);
    }
  }
  const verification = error?.verification || document.verification;
  if (typeof verification?.ok === 'boolean') found.push(`Policy verification passed: ${verification.ok}`);
  if (Array.isArray(verification?.errors)) {
    found.push(...verification.errors.filter((value) => typeof value === 'string').slice(0, 8));
  }
  let why = 'Guard did not complete the requested operation. The available evidence does not establish a remedy yet.';
  let nextSteps = ['Run nosh-guard doctor to inspect host prerequisites.',
    'Run nosh-guard runs to inspect retained runs before retrying.'];
  let expected = 'These checks should identify the failed prerequisite or retained run that needs attention; they do not retry the launch.';
  if (code === 'GUARD_RUNTIME_IDENTITY_MISMATCH') {
    why = 'The container did not match the running workload Guard was required to verify.';
    nextSteps = ['Use the retained state and log above to diagnose the workload startup failure.',
      'Run nosh-guard runs to confirm the remaining run state before retrying.'];
    expected = 'After correcting the reported startup failure, retry the original command; the workload must remain running and pass identity verification.';
  } else if (code === 'GUARD_STANDALONE_INGRESS_UNAVAILABLE') {
    why = 'This Guard build has no backend that can enforce the requested standalone ingress policy.';
    nextSteps = ['Keep this launch stopped; an ingress enforcement backend is required before this mode can run.'];
    expected = 'Retrying the same request on this build will still fail. Changing enforcement mode would change the requested protection.';
  }
  return sanitizeLaunchDiagnostic({ summary: error?.message || 'Guard operation failed', found,
    why, next_steps: nextSteps, expected });
}

export function renderGuardDiagnostic(error) {
  const diagnostic = guardLaunchDiagnostic(error);
  return [
    `Stopped: ${diagnostic.summary}`,
    ...(diagnostic.stage ? [`  Stage: ${diagnostic.stage}`] : []),
    'Found:', ...((diagnostic.found.length ? diagnostic.found : ['No additional evidence was returned.']).map((line) => `  ${line}`)),
    `Why: ${diagnostic.why}`,
    'Next:', ...diagnostic.next_steps.map((line) => `  ${line}`),
    `Expected: ${diagnostic.expected}`,
  ].join('\n') + '\n';
}

export function appendDiagnostic(text, filename = process.env.NOSH_DIAGNOSTIC_FILE) {
  if (!filename || typeof process.getuid !== 'function') return false;
  let fd;
  try {
    // No creation, symlink following, FIFO blocking, or changes to file permissions.
    fd = openSync(filename, constants.O_WRONLY | constants.O_APPEND | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const info = fstatSync(fd);
    if (!info.isFile() || info.uid !== process.getuid() || (info.mode & 0o777) !== 0o600
        || info.nlink !== 1 || info.size >= MAX_SINK_BYTES) return false;
    const remaining = MAX_SINK_BYTES - info.size;
    const buffer = Buffer.from(text);
    if (buffer.length > remaining) return false;
    writeSync(fd, buffer);
    return true;
  } catch {
    return false;
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch { /* A diagnostic sink must not mask the error. */ }
    }
  }
}

export function emitGuardDiagnostic(error, write = (text) => process.stderr.write(text)) {
  const text = renderGuardDiagnostic(error);
  write(text);
  appendDiagnostic(text);
  return text;
}
