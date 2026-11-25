'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const appRoot = path.resolve(__dirname, '..');
const dockerfile = fs.readFileSync(
  path.join(appRoot, 'docker/Dockerfile.nosh'),
  'utf8',
);

function parseStages(source) {
  const headers = [...source.matchAll(
    /^FROM\s+(\S+)\s+AS\s+([A-Za-z0-9_.-]+)\s*$/gmi,
  )];
  const stages = new Map();

  for (const [index, match] of headers.entries()) {
    const next = headers[index + 1];
    stages.set(match[2].toLowerCase(), {
      base: match[1].toLowerCase(),
      body: source.slice(match.index + match[0].length, next?.index),
    });
  }

  return { headers, stages };
}

function stageAncestors(stages, target) {
  const ancestors = [];
  let current = target;

  while (stages.has(current)) {
    assert.ok(
      !ancestors.includes(current),
      `Docker stage dependency cycle at ${current}`,
    );
    ancestors.push(current);
    current = stages.get(current).base;
  }

  return ancestors;
}

test('Cached Ollama is installed in an isolated artifact stage and copied narrowly', () => {
  const { stages } = parseStages(dockerfile);
  const globalArguments = dockerfile.slice(0, dockerfile.indexOf('\nFROM '));
  const dist = stages.get('ollama-dist');
  const ollama = stages.get('ollama');

  assert.ok(dist, 'missing internal ollama-dist stage');
  assert.ok(ollama, 'missing public ollama stage');
  assert.equal(dist.base, '${node_image}');
  assert.equal(ollama.base, 'agent');

  assert.doesNotMatch(globalArguments, /OLLAMA_(?:VERSION|SHA256)/);
  const feature = fs.readFileSync(path.join(appRoot, 'docker/Dockerfile.nosh-ollama'), 'utf8');
  for (const source of [dist.body, feature]) {
    assert.match(source, /# nosh-cached-tool: ollama/);
    assert.match(source, /COPY --from=nosh-tool-cache ollama\/bin\/ollama/);
    assert.match(source, /COPY --from=nosh-tool-cache ollama\/lib\/ollama/);
    assert.doesNotMatch(source, /curl|install\.sh|ollama serve/);
  }

  const copiedPaths = [...ollama.body.matchAll(
    /^COPY --from=ollama-dist\s+(\S+)\s+(\S+)$/gm,
  )].map((match) => match.slice(1));
  assert.deepEqual(copiedPaths, [
    ['/usr/local/bin/ollama', '/usr/local/bin/ollama'],
    ['/usr/local/lib/ollama', '/usr/local/lib/ollama'],
  ]);
  assert.doesNotMatch(
    ollama.body,
    /^COPY --from=ollama-dist \/usr\/local\/?\s/m,
    'the public image must not copy the complete artifact filesystem',
  );
  assert.match(ollama.body, /io\.notty\.feature\.ollama="true"/);

  const rootUser = ollama.body.indexOf('USER root');
  const firstCopy = ollama.body.indexOf('COPY --from=ollama-dist');
  const restoredUser = ollama.body.lastIndexOf('USER $USERNAME');
  const restoredWorkdir = ollama.body.lastIndexOf('WORKDIR /app');
  assert.ok(rootUser >= 0 && firstCopy > rootUser);
  assert.ok(restoredUser > firstCopy);
  assert.ok(restoredWorkdir > restoredUser);
});

test('all existing public image targets remain Ollama-free', () => {
  const { headers, stages } = parseStages(dockerfile);
  const expectedParents = new Map([
    ['base', 'runtime-system'],
    ['local', 'feature-antigravity'],
    ['agent', 'local'],
    ['ansi-dos', 'local'],
    ['hardware', 'ansi-dos'],
    ['cdev', 'ansi-dos'],
    ['full', 'cdev'],
  ]);

  for (const [target, parent] of expectedParents) {
    assert.equal(stages.get(target)?.base, parent, `${target} stage parent`);
    assert.ok(
      !stageAncestors(stages, target).some(
        (stage) => stage === 'ollama' || stage === 'ollama-dist',
      ),
      `${target} must not inherit an Ollama stage`,
    );
  }

  const base = stages.get('runtime-system').body;
  assert.match(base, /io\.notty\.feature\.ollama="false"/);
  assert.doesNotMatch(
    base,
    /OLLAMA_(?:VERSION|SHA256)|ollama-linux|\/usr\/local\/(?:bin|lib)\/ollama|\bzstd\b/,
  );
  assert.equal(
    headers.at(-1)[2].toLowerCase(),
    'full',
    'a target-less Docker build must still finish at an Ollama-free stage',
  );
});
