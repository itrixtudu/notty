import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';

const script = fileURLToPath(new URL('../../scripts/nosh-tool-policy.py', import.meta.url));
function invoke(command, document, workdir, mode, pairMounts = null, extraArgs = []) {
  const args = ['-I', '-S', script, command, '--workdir', workdir];
  args.push(...extraArgs);
  if (mode) args.push('--tool-mode', mode);
  if (pairMounts) {
    args.push('--guard-pair-mounts');
    document = { container: document, pairMounts };
  }
  return new Promise((resolve, reject) => {
    const child = spawn('python3', args, { stdio: ['pipe', 'pipe', 'pipe'] });
    const output = [], errors = [];
    let size = 0;
    let failure;
    const timer = setTimeout(() => { failure = new Error('Environment policy verification timed out'); child.kill(); }, 30000);
    for (const [stream, chunks] of [[child.stdout, output], [child.stderr, errors]]) {
      stream.on('data', chunk => {
        size += chunk.length;
        if (size > 32 * 1024 * 1024) {
          failure = new Error('Environment policy output exceeded its limit'); child.kill();
        } else chunks.push(chunk);
      });
    }
    child.on('error', error => { failure = error; });
    child.stdin.on('error', error => { failure ||= error; });
    child.on('close', code => {
      clearTimeout(timer);
      if (failure || code !== 0) {
        reject(new Error(`Nosh environment policy rejected the container: ${failure?.message || Buffer.concat(errors).toString().trim()}`));
        return;
      }
      try { resolve(JSON.parse(Buffer.concat(output).toString())); } catch (error) { reject(error); }
    });
    child.stdin.end(JSON.stringify(document));
  });
}
export async function applyToolEnvironment(spec, workdir, mode, pairMounts = null) {
  if (!pairMounts) return invoke('spec', spec, workdir, mode);
  const selected = Object.entries(pairMounts).map(([target, mount]) => `${mount.source}:${target}:${mount.writable ? 'rw' : 'ro'}`);
  if (selected.some(bind => !spec.HostConfig.Binds.includes(bind))) throw new Error('Guard paired tool-policy mount is missing');
  const input = structuredClone(spec);
  input.HostConfig.Binds = input.HostConfig.Binds.filter(bind => !selected.includes(bind));
  const adapted = await invoke('spec', input, workdir, mode);
  adapted.HostConfig.Binds.push(...selected);
  adapted.Labels['io.notty.tool-policy.mount-digest'] = `sha256:${crypto.createHash('sha256')
    .update(JSON.stringify([...adapted.HostConfig.Binds].sort())).digest('hex')}`;
  return adapted;
}
export const verifyToolEnvironment = (inspected, workdir, mode, pairMounts = null) =>
  invoke('verify-spec', inspected, workdir, mode, pairMounts);

export async function deactivateToolEnvironment(workdir, { dryRun = false } = {}) {
  const workloads = [];
  for (const workload of ['dev', 'run']) {
    workloads.push(await invoke('deactivate', {}, workdir, null, null,
      ['--workload', workload, ...(dryRun ? ['--dry-run'] : [])]));
  }
  return { changed: workloads.some((entry) => entry.changed), workloads };
}
