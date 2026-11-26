'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const root = path.resolve(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'docker/Dockerfile.nosh'), 'utf8');
const pin = JSON.parse(fs.readFileSync(path.join(root, 'fixtures/ghostty/source.json'), 'utf8'));

function stages(text) {
  const headers = [...text.matchAll(/^FROM (\S+) AS (\S+)\s*$/gm)];
  return new Map(headers.map((h, i) => [h[2], {
    parent: h[1], body: text.slice(h.index + h[0].length, headers[i + 1]?.index),
  }]));
}

test('lean RUN crosses the artifact boundary without inheriting the development stack', () => {
  const graph = stages(source);
  assert.equal(graph.get('base').parent, 'runtime-system');
  assert.equal(graph.get('runtime-system').parent, '${NODE_IMAGE}');
  const runtime = graph.get('runtime-system').body;
  assert.match(runtime, /COPY --from=application-build \/app \/app/);
  assert.match(runtime, /apt-get install[^;]*\bjq\b/s);
  assert.doesNotMatch(runtime, /npm install|apt-get install[^;]*(?:g\+\+|ncat|make|gcc)/s);
  assert.match(runtime, /CMD \["node", "\/app\/server.js"\]/);
  assert.doesNotMatch(runtime, /COPY --from=nosh-tool-cache/);
  assert.match(graph.get('base').body, /\/usr\/local\/bin\/npm/);
  assert.match(graph.get('base').body, /\/usr\/bin\/apt/);
  assert.match(graph.get('base').body, /\/usr\/lib\/apt \/usr\/lib\/dpkg/);
  assert.match(graph.get('base').body, /Unexpected runtime executable/);
  assert.equal(graph.get('feature-base').parent, 'runtime-system');
  assert.equal(graph.get('service').parent, 'base');
});

test('Zig versions and Ghostty source identity are explicit and headless tooling stays separate', () => {
  const zig = fs.readFileSync(path.join(root, 'docker/Dockerfile.nosh-zig'), 'utf8');
  assert.match(pin.revision, /^[0-9a-f]{40}$/);
  assert.match(pin.nodeImage, /^node:.*trixie-slim@sha256:[0-9a-f]{64}$/);
  assert.match(zig, new RegExp(`test "\\$\\(zig version\\)" = ${pin.zigVersion.replaceAll('.', '\\.')}`));
  assert.doesNotMatch(zig, /xvfb|xcompmgr|xauth/i);
  const runtime = fs.readFileSync(path.join(root, 'fixtures/ghostty/Dockerfile.nosh-ghostty'), 'utf8');
  assert.match(runtime, /FROM \$\{NOSH_RUNTIME_BASE\} AS runtime/);
  assert.match(runtime, /COPY zig-out\/ \/usr\/local\//);
  assert.match(runtime, /rm -rf \/var\/lib\/apt\/lists\/\* \/usr\/lib\/apt \/usr\/lib\/dpkg/);
  const verify = fs.readFileSync(path.join(root, 'fixtures/ghostty/verify-runtime.sh'), 'utf8');
  assert.match(verify, /test ! -e \/usr\/lib\/apt/);
  assert.match(verify, /test ! -e \/usr\/lib\/dpkg/);
  assert.doesNotMatch(runtime, /COPY[^\n]*(?:\/home|\.codex|\.claude)|apt-get install[^;]*xvfb/s);
  const qa = fs.readFileSync(path.join(root, 'fixtures/ghostty/headless-qa.sh'), 'utf8');
  assert.match(qa, /ghostty-child-ok/);
  assert.match(qa, /--network none/);
  assert.doesNotMatch(qa, /docker\.sock|--privileged|--network host/);
});

function fixture(t, overrides = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-ghostty-fixture-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const bin = path.join(directory, 'bin'); fs.mkdirSync(bin);
  fs.writeFileSync(path.join(bin, 'git'), `#!/bin/sh\nif [ "$1" = rev-parse ]; then printf '%s\\n' "$TEST_REVISION"; else exit "\${TEST_DIRTY:-0}"; fi\n`, { mode: 0o755 });
  fs.writeFileSync(path.join(bin, 'zig'), `#!/bin/sh\nif [ "$1" = version ]; then printf '%s\\n' "$TEST_ZIG"; exit; fi\nmkdir -p zig-out/bin zig-out/share/ghostty\nprintf binary > zig-out/bin/ghostty\nchmod +x zig-out/bin/ghostty\nprintf resource > zig-out/share/ghostty/resource\n`, { mode: 0o755 });
  return {
    directory,
    result: spawnSync('bash', [path.join(root, 'fixtures/ghostty/build.sh')], {
      cwd: directory, encoding: 'utf8',
      env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, TEST_REVISION: pin.revision, TEST_ZIG: pin.zigVersion, ...overrides },
    }),
  };
}

test('Ghostty BUILD gate rejects wrong source or toolchain before compiling', (t) => {
  for (const options of [{ TEST_REVISION: 'b'.repeat(40) }, { TEST_ZIG: '0.17.0' }, { TEST_DIRTY: '1' }]) {
    const { directory, result } = fixture(t, options);
    assert.equal(result.status, 2, result.stderr);
    assert.equal(fs.existsSync(path.join(directory, 'zig-out')), false);
  }
});

test('Ghostty BUILD manifest covers binary and runtime resource artifacts', (t) => {
  const { directory, result } = fixture(t);
  assert.equal(result.status, 0, result.stderr);
  const manifest = fs.readFileSync(path.join(directory, 'ghostty-artifacts.sha256'), 'utf8');
  assert.match(manifest, /^[a-f0-9]{64}  zig-out\/bin\/ghostty$/m);
  assert.match(manifest, /^[a-f0-9]{64}  zig-out\/share\/ghostty\/resource$/m);
});
