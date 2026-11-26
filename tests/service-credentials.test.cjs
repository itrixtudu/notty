'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-service-auth-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return { root, env: { NOTTY_SERVICE_STATE_DIR: root, NOTTY_BASIC_AUTH_ENABLED: 'true' } };
}

test('Basic rotation stores only a verifier and immediately invalidates the old password', async t => {
  const { root, env } = fixture(t);
  const { rotateBasicCredential } = await import('../lib/serviceCredentials.js');
  const { validateHttpBasicAuthRequest, getHttpBasicAuthInfo } = await import('../lib/httpBasicAuth.js');
  const check = password => validateHttpBasicAuthRequest({ headers: {
    authorization: `Basic ${Buffer.from('notty:' + password).toString('base64')}`
  } }, { env });
  const first = rotateBasicCredential(env);
  assert.equal(check(first.password).ok, true);
  const second = rotateBasicCredential(env);
  assert.equal(check(first.password).ok, false);
  assert.equal(check(second.password).ok, true);
  const saved = fs.readFileSync(path.join(root, 'basic.json'), 'utf8');
  assert.ok(!saved.includes(first.password) && !saved.includes(second.password));
  assert.equal(fs.statSync(path.join(root, 'basic.json')).mode & 0o777, 0o600);
  assert.deepEqual(getHttpBasicAuthInfo({ env }), { enabled: true, configured: true, username: 'notty', realm: 'notty' });
});

test('isolated Basic auth never falls back to plaintext env and refuses redirected state', async t => {
  const { root, env } = fixture(t);
  const { rotateBasicCredential } = await import('../lib/serviceCredentials.js');
  const { getHttpBasicAuthInfo } = await import('../lib/httpBasicAuth.js');
  assert.equal(getHttpBasicAuthInfo({env:{...env,NOTTY_BASIC_AUTH_USERNAME:'notty',NOTTY_BASIC_AUTH_PASSWORD:'poison'}}).configured, false);
  fs.symlinkSync(path.join(root, 'target'), path.join(root, 'basic.json'));
  assert.throws(() => rotateBasicCredential(env));
});

test('operator initialization prints fresh values once and persists only hashed/verifier state', t => {
  const { root, env } = fixture(t);
  env.NOSH_PAIR_ID = 'fixture-pair';
  fs.writeFileSync(path.join(root, 'runtime.json'), JSON.stringify({ schemaVersion: 1,
    pairId: env.NOSH_PAIR_ID, selectedServices: ['notty-mcp'] }), { mode: 0o600 });
  const run = (...args) => spawnSync(process.execPath, ['scripts/auth-state-cli.mjs', ...args], {
    encoding:'utf8', env:{PATH:process.env.PATH,...env,NOTTY_WORKDIR:root},timeout:10000
  });
  const initial = run('init');
  assert.equal(initial.status, 0, initial.stderr);
  const password = initial.stdout.match(/Basic password \(shown once\): (\S+)/)[1];
  const otp = initial.stdout.match(/Spawn OTP \(shown once\): (\S+)/)[1];
  const again = run('init');
  assert.equal(again.status, 0, again.stderr);
  assert.doesNotMatch(again.stdout, /password \(shown once\)|OTP \(shown once\)/);
  for (const file of ['basic.json','auth-initialized.json','auth/auth.sqlite3']) {
    const bytes=fs.readFileSync(path.join(root,file));
    assert.equal(bytes.includes(Buffer.from(password)),false);
    assert.equal(bytes.includes(Buffer.from(otp)),false);
  }
  const rotated=run('basic','rotate');
  assert.equal(rotated.status,0,rotated.stderr);
  assert.ok(!rotated.stdout.includes(password));
  const minted=run('otp');
  assert.equal(minted.status,0,minted.stderr);
  assert.ok(!minted.stdout.includes(otp));
});

test('Collab-only initialization creates no unused HTTP password or OTP', t => {
  const { root, env } = fixture(t);
  env.NOSH_PAIR_ID = 'fixture-pair';
  fs.writeFileSync(path.join(root, 'runtime.json'), JSON.stringify({ schemaVersion: 1,
    pairId: env.NOSH_PAIR_ID, selectedServices: ['collab'] }), { mode: 0o600 });
  const run = (...args) => spawnSync(process.execPath, ['scripts/auth-state-cli.mjs', ...args], {
    encoding: 'utf8', env: { PATH: process.env.PATH, ...env, NOTTY_WORKDIR: root }, timeout: 10000,
  });
  for (let index = 0; index < 2; index += 1) {
    const initial = run('init');
    assert.equal(initial.status, 0, initial.stderr);
    assert.doesNotMatch(initial.stdout, /password \(shown once\)|OTP \(shown once\)/);
  }
  assert.equal(fs.existsSync(path.join(root, 'basic.json')), false);
  assert.equal(fs.existsSync(path.join(root, 'auth/auth.sqlite3')), false);
  assert.equal(run('basic', 'rotate').status, 1);
  assert.equal(run('otp').status, 1);
  fs.writeFileSync(path.join(root, 'runtime.json'), JSON.stringify({ schemaVersion: 1,
    pairId: env.NOSH_PAIR_ID, selectedServices: ['collab', 'notty-mcp'] }), { mode: 0o600 });
  const nottyAdded = run('init');
  assert.equal(nottyAdded.status, 0, nottyAdded.stderr);
  assert.match(nottyAdded.stdout, /Basic password \(shown once\)/);
  assert.match(nottyAdded.stdout, /Spawn OTP \(shown once\)/);
});

test('service status ignores unregistered lookalikes and rejects reused PIDs and ambiguity', async t => {
  const { root, env } = fixture(t);
  env.NOSH_PAIR_ID='synthetic-pair';
  const { processIdentity, readServiceRuntime, writeServiceDocument } = await import('../lib/serviceCredentials.js');
  const procRoot=path.join(root,'proc');
  const fakeProcess=(pid,script,startTime='99')=>{
    const directory=path.join(procRoot,String(pid));
    fs.mkdirSync(directory,{recursive:true});
    const fields=Array(30).fill('0'); fields[0]='S'; fields[19]=startTime;
    fs.writeFileSync(path.join(directory,'stat'),`${pid} (node) ${fields.join(' ')}`);
    fs.writeFileSync(path.join(directory,'cmdline'),`${process.execPath}\0${script}\0`);
    if(!fs.existsSync(path.join(directory,'exe'))) fs.symlinkSync(fs.realpathSync(process.execPath),path.join(directory,'exe'));
  };
  fakeProcess(10,'/app/scripts/nosh-services.mjs');
  fakeProcess(11,'/app/server.js');
  fakeProcess(12,'/tmp/forged/server.js');
  const registry={schemaVersion:1,pairId:env.NOSH_PAIR_ID,workspace:'/logical/workspace',
    supervisor:processIdentity(10,'/app/scripts/nosh-services.mjs',procRoot),services:[
      {service:'notty-mcp',...processIdentity(11,'/app/server.js',procRoot),bindHost:'0.0.0.0',port:'3000'}]};
  writeServiceDocument('runtime.json',registry,env);
  const status=readServiceRuntime(env,{procRoot});
  assert.equal(status.services.length,1);
  assert.equal(status.services[0].pid,11);
  assert.equal(status.services[0].status,'running');
  fakeProcess(11,'/app/server.js','100');
  assert.equal(readServiceRuntime(env,{procRoot}).services[0].status,'stale');
  registry.services.push({...registry.services[0],pid:12});
  writeServiceDocument('runtime.json',registry,env);
  assert.throws(()=>readServiceRuntime(env,{procRoot}),/ambiguous/);
});
