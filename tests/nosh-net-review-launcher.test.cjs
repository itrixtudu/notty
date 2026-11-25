const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const repo = path.resolve(__dirname, '..');
const hasJq = spawnSync('jq', ['--version']).status === 0;

test('review rejects a recording for a different selected image before launching tooling', { skip: !hasJq }, t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-review-scope-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const workspace = path.join(root, 'workspace');
  fs.mkdirSync(workspace);
  const key = require('node:crypto').createHash('sha256').update(workspace).digest('hex');
  const mirror = path.join(root, '.nosh/net-profiles', `image-${key}-dev`);
  const candidate = path.join(mirror, 'review-candidates', key, 'saved-revision');
  fs.mkdirSync(candidate, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(mirror, 'current.json'), JSON.stringify({ workspace: { path: workspace } }), { mode: 0o600 });
  fs.writeFileSync(path.join(candidate, 'egress-profile.json'), JSON.stringify({ spec: { target: { imageDigest: `sha256:${'a'.repeat(64)}` } } }), { mode: 0o600 });
  const result = spawnSync('bash', [path.join(repo, 'scripts/nosh-net-review.sh'), 'review',
    '--workdir', workspace, '--workload', 'dev', '--revision', 'saved-revision',
    '--expected-image', `sha256:${'b'.repeat(64)}`], {
    env: { ...process.env, HOME: root, NOSH_NET_REVIEW_DOCKER_BIN: 'true',
      NOSH_PROFILE_REVIEW_IMAGE_CONFIG: path.join(root, 'absent') }, encoding: 'utf8',
  });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /recording belongs to a different image/);
});

test('Apply help explains setup without Docker or signing configuration', () => {
  const result = spawnSync('bash', [path.join(repo, 'scripts/nosh.sh'), 'net', 'apply', '--help'], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /mode 0600/);
  assert.match(result.stdout, /reviewPrivateKey/);
  assert.match(result.stdout, /deploymentPrivateKey/);
});

test('host Apply isolates signing roles and repeating the active selection issues no grant', { skip: !hasJq }, t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nosh-apply-launcher-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const directories = ['bin', 'scripts', 'workspace', 'review', 'review/runtime', 'review/decisions', 'export', 'export/key', 'export/key/revision', 'state', 'keys'];
  for (const name of directories) fs.mkdirSync(path.join(root, name), { mode: 0o700 });
  const write = (name, data, mode = 0o600) => fs.writeFileSync(path.join(root, name), data, { mode });
  for (const script of ['nosh-net-review.sh', 'nosh-inventory.sh']) {
    fs.copyFileSync(path.join(repo, 'scripts', script), path.join(root, 'scripts', script));
  }
  write('scripts/install-nosh-launchers.sh', `#!/bin/sh\nprintf '%s\\n' '${JSON.stringify({ guardReady: true, guardPrefix: root })}'\n`, 0o700);
  const digest = `sha256:${'d'.repeat(64)}`;
  const tooling = `sha256:${'a'.repeat(64)}`;
  const session = { toolingImage: tooling, runtimeCandidate: path.join(root, 'export/key/revision'), workdir: path.join(root, 'workspace'), revision: 'revision', imageDigest: tooling };
  write('review/runtime/review-session.json', JSON.stringify(session));
  write('export/key/revision/egress-profile.json', JSON.stringify({ spec: { launch: { config: { workload: 'dev' } } } }));
  for (const key of ['review', 'public', 'deployment']) write(`keys/${key}.pem`, 'fixture');
  write('apply.json', JSON.stringify({ schemaVersion: 1, reviewPrivateKey: path.join(root, 'keys/review.pem'), reviewPublicKey: path.join(root, 'keys/public.pem'), deploymentPrivateKey: path.join(root, 'keys/deployment.pem'), reviewAudience: 'review', deploymentAudience: 'guard' }));
  write('bin/sudo', '#!/bin/sh\n[ "$1" != -- ] || shift\nexec "$@"\n', 0o700);
  write('bin/docker', `#!/usr/bin/env node
const fs = require('node:fs'), path = require('node:path');
const args = process.argv.slice(2), root = process.env.TEST_APPLY_ROOT;
fs.appendFileSync(path.join(root, 'events.jsonl'), JSON.stringify(args)+'\\n');
if (args[0] === 'image') { console.log(process.env.TEST_TOOLING+'|1'); process.exit(0); }
if (args[0] === 'container') process.exit(1);
if (args.includes('/app/scripts/nosh-inventory.py')) {
 if (args.includes('--version')) { console.log('nosh-inventory 1'); process.exit(0); }
 const outputMount=args.find(v=>v.startsWith('type=bind,src=') && v.endsWith('dst=/output'));
 const output=outputMount.split(',')[1].slice(4);
 const {inventoryDocument}=require(process.env.TEST_INVENTORY_FIXTURE);
 fs.writeFileSync(path.join(output,'source.spdx.json'),JSON.stringify(inventoryDocument('source',process.env.TEST_TOOLING)),{mode:0o600});
 console.log('{}'); process.exit(0);
}
const mounts = args.filter((v,i) => args[i-1] === '--mount');
const io = mounts.find(v => v.includes('dst=/policy-io'));
const stage = io ? io.split(',')[1].slice(4) : args[args.indexOf('--output')+1];
const write = (name, value) => { const file=path.join(stage,name); fs.mkdirSync(path.dirname(file),{recursive:true}); fs.writeFileSync(file,JSON.stringify(value)); };
if (args.includes('snapshot')) console.log(JSON.stringify({session:JSON.parse(fs.readFileSync(path.join(root,'review/runtime/review-session.json'))),reviewer:'Operator'}));
else if (args.includes('project')) {
 write('projected/rendered/ebpf-policy.json',{rules:[]});
 console.log(JSON.stringify({activationEligible:true,leafBundleDigest:'leaf',targetReviewSetDigest:'confirmation',targetBindingDigest:'binding'}));
} else if (args.includes('approve')) { write('approval/approval-envelope.dsse.json',{}); console.log('{}'); }
else if (args.includes('grant')) { write('deployment/deployment-grant.dsse.json',{}); console.log('{}'); }
else process.exit(2);
`, 0o700);
  write('bin/nosh-guard', `#!/usr/bin/env node
const fs=require('node:fs'), path=require('node:path');
const file=path.join(process.env.TEST_APPLY_ROOT,'active.json');
fs.appendFileSync(path.join(process.env.TEST_APPLY_ROOT,'guard-events.jsonl'),JSON.stringify(process.argv.slice(2))+'\\n');
if (process.argv[3] === 'activate') fs.writeFileSync(file,JSON.stringify({leafBundleDigest:'leaf',decisionSetDigest:process.env.TEST_DECISIONS,activatedAt:'2026-09-16T00:00:00Z'}));
console.log(JSON.stringify({activeGrantSetDigest:'grants',activation:fs.existsSync(file)?JSON.parse(fs.readFileSync(file)):null}));
`, 0o700);
  const env = { ...process.env, PATH: `${root}/bin:${process.env.PATH}`, TEST_APPLY_ROOT: root, TEST_TOOLING: tooling, TEST_DECISIONS: digest, TEST_INVENTORY_FIXTURE:path.join(repo,'tests/helpers/inventory-fixture.cjs'),
    NOSH_NET_REVIEW_DOCKER_BIN: path.join(root, 'bin/docker'), NOSH_GUARD_PRIVILEGED_BIN: path.join(root, 'bin/nosh-guard'),
    NOSH_POLICY_APPLY_CONFIG: path.join(root, 'apply.json'), NOSH_PROFILE_REVIEW_STATE_ROOT: path.join(root, 'state'),
    NOSH_PROFILE_REVIEW_IMAGE_CONFIG: path.join(root, 'absent'), NOSH_POLICY_TOOLING_IMAGE: tooling };
  const launch = (extra = []) => spawnSync('bash', [path.join(root, 'scripts/nosh-net-review.sh'), 'apply', '--review', path.join(root, 'review'), '--decision-digest', digest, '--yes', ...extra], { env, encoding: 'utf8' });
  const receipt=path.join(root,'state','result.json');
  let result = launch(['--result-json',receipt]);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.equal(JSON.parse(fs.readFileSync(receipt)).workspace,session.workdir);
  assert.equal(JSON.parse(fs.readFileSync(receipt)).decisionDigest,digest);
  assert.match(result.stdout,/guard.*net enforce/);
  const events = () => fs.readFileSync(path.join(root, 'events.jsonl'), 'utf8').trim().split('\n').map(JSON.parse);
  const approval = events().find(args => args.includes('approve'));
  const grant = events().find(args => args.includes('grant'));
  assert.ok(approval.some(arg => arg.includes('keys/review.pem')));
  assert.ok(!approval.some(arg => arg.includes('keys/deployment.pem')));
  assert.ok(grant.some(arg => arg.includes('keys/deployment.pem')));
  assert.ok(!grant.some(arg => arg.includes('keys/review.pem')));
  assert.equal(JSON.parse(fs.readFileSync(path.join(root, 'review/decisions/applied.json'))).decisionDigest, digest);
  result = launch();
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /already applied/);
  assert.equal(events().filter(args => args.includes('grant')).length, 1);
  result=launch(['--result-json',receipt]);
  assert.notEqual(result.status,0);
  assert.match(result.stderr,/new absolute path/);
  write('export/key/revision/egress-profile.json', JSON.stringify({ spec: { launch: { config: {
    workload: 'dev', roleBinding: { role: 'service', pairDigest: `sha256:${'e'.repeat(64)}` }
  } } } }));
  fs.unlinkSync(path.join(root, 'active.json'));
  result = launch(['--role', 'service']);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  const roleCalls = fs.readFileSync(path.join(root, 'guard-events.jsonl'), 'utf8').trim().split('\n').map(JSON.parse).slice(-4);
  assert.equal(roleCalls.length, 4);
  assert.ok(roleCalls.every(args => args[args.indexOf('--role') + 1] === 'service'));
  result = launch(['--role', 'workload']);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /another service-pair role/);
  const grants = events().filter(args => args.includes('grant')).length;
  write('scripts/install-nosh-launchers.sh', '#!/bin/sh\nprintf \'%s\\n\' \'{"guardReady":false}\'\nexit 1\n', 0o700);
  result = launch();
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /protected Guard/);
  assert.equal(events().filter(args => args.includes('grant')).length, grants);
});
