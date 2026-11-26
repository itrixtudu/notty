import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export async function stopAttachedBurpBuild(session, deps = {}) {
  if (session.phase !== 'build' || session.ownerUid !== process.getuid() || !session.profileProcess) {
    throw new Error('capture has no verified caller-owned profiling process; stop the profiling job first');
  }
  const script = fileURLToPath(new URL('../../scripts/nosh-stop-burp-build.py', import.meta.url));
  const result = (deps.spawnSyncImpl || spawnSync)('python3', ['-I', '-S', script], {
    input: JSON.stringify(session.profileProcess), encoding: 'utf8', timeout: 45000,
  });
  if (result.error || result.status !== 0) throw new Error(result.stderr?.trim() || 'could not stop the attached profiling process');
}
