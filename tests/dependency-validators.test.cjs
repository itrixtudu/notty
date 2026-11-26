const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const modulePath = path.resolve(__dirname, '../scripts/release/dependency-validators.mjs');
const validators = import(modulePath);

function documents() {
  const manifest = { name: 'example', version: '1.0.0', private: true,
    dependencies: { example: '1.0.0' }, bin: { example: './cli.js' } };
  const lock = { name: manifest.name, version: manifest.version, lockfileVersion: 3,
    requires: true, packages: {
      '': { name: manifest.name, version: manifest.version,
        dependencies: manifest.dependencies, bin: { example: 'cli.js' } },
      'node_modules/example': { resolved: 'https://registry.npmjs.org/example/-/example-1.0.0.tgz',
        integrity: 'sha512-YWJjZA==' },
    } };
  return { manifest, lock };
}

test('both named policies accept current registry provenance and root metadata', async () => {
  const { validateManifestAndLock, validateLockSources, validationPolicies } = await validators;
  const { manifest, lock } = documents();
  for (const policy of validationPolicies) {
    assert.deepEqual(validateManifestAndLock(manifest, lock, policy), []);
    assert.deepEqual(validateLockSources(lock, policy), []);
  }
  assert.throws(() => validateLockSources(lock, 'unknown'), /unknown validation policy/);
});

test('release and generation retain different link and integrity requirements', async () => {
  const { validateLockSources } = await validators;
  const { lock } = documents();
  lock.packages['node_modules/example'] = { link: true };
  assert.deepEqual(validateLockSources(lock, 'release-audit'), []);
  assert.match(validateLockSources(lock, 'lock-generation').join('\n'), /link records/);
  lock.packages['node_modules/example'] = { resolved: 'https://registry.npmjs.org/example', integrity: 'sha512-' };
  assert.deepEqual(validateLockSources(lock, 'release-audit'), []);
  assert.match(validateLockSources(lock, 'lock-generation').join('\n'), /sha512 integrity/);
});

test('strict manifest parity and release publication policy stay separate', async () => {
  const { validateManifestAndLock } = await validators;
  const { manifest, lock } = documents();
  lock.lockfileVersion = 2;
  lock.requires = false;
  lock.packages[''].dependencies = { example: '2.0.0' };
  assert.deepEqual(validateManifestAndLock(manifest, lock, 'release-audit'), []);
  const errors = validateManifestAndLock(manifest, lock, 'lock-generation').join('\n');
  assert.match(errors, /lockfileVersion 3/);
  assert.match(errors, /requires=true/);
  assert.match(errors, /dependencies does not match/);
  const clean = documents();
  delete clean.manifest.private;
  assert.match(validateManifestAndLock(clean.manifest, clean.lock, 'release-audit').join('\n'), /publishConfig/);
  assert.deepEqual(validateManifestAndLock(clean.manifest, clean.lock, 'lock-generation'), []);
});

test('advisories fail closed on totals or npm failures and preserve finding data', async () => {
  const { evaluateAuditReport } = await validators;
  const clean = { metadata: { vulnerabilities: { total: 0 } } };
  assert.equal(evaluateAuditReport(clean, 0).ok, true);
  assert.equal(evaluateAuditReport(clean, 1).ok, false);
  assert.equal(evaluateAuditReport({}, 0).missingTotals, true);
  const finding = evaluateAuditReport({ metadata: { vulnerabilities: { total: 1 } },
    vulnerabilities: { dependency: { severity: 'high', isDirect: true } } }, 1);
  assert.equal(finding.ok, false);
  assert.deepEqual(finding.findings, [{ name: 'dependency', severity: 'high', direct: true }]);
});

test('generator validation preserves stdout for lockfile transport', t => {
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'notty-validator-'));
  t.after(() => fs.rmSync(temporary, { recursive: true, force: true }));
  const { manifest, lock } = documents();
  const packagePath = path.join(temporary, 'package.json');
  const lockPath = path.join(temporary, 'package-lock.json');
  fs.writeFileSync(packagePath, JSON.stringify(manifest));
  fs.writeFileSync(lockPath, JSON.stringify(lock));
  const result = childProcess.spawnSync(process.execPath,
    [modulePath, 'metadata', 'lock-generation', packagePath, lockPath], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /lockfile validated: 1 dependency records/);
  fs.writeFileSync(lockPath, 'not JSON');
  const invalid = childProcess.spawnSync(process.execPath,
    [modulePath, 'advisories', 'lock-generation', lockPath, '0'], { encoding: 'utf8' });
  assert.equal(invalid.status, 1);
  assert.equal(invalid.stdout, '');
  assert.match(invalid.stderr, /invalid npm audit response/);
});
