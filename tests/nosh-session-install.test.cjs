const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const source = fs.readFileSync(path.join(__dirname, '../scripts/install-nosh-guard-host-bundle.sh'), 'utf8');
const functions = source.slice(source.indexOf('# Session configuration is separate'), source.indexOf('run_install() {'));
function shell(body, input = '') {
  return spawnSync('bash', ['-c', `set -eu\n${functions}\n${body}`], {input, encoding:'utf8'});
}
test('session choices require explicit unattended authorization', () => {
  const result = shell('SESSION_YES=0; session_answer "Enable protection?"');
  assert.equal(result.status, 2);
  assert.match(result.stderr, /explicit option or --yes/);
  assert.equal(shell('SESSION_YES=1; session_answer "Enable protection?"').status, 0);
});
test('interactive session prompt defaults Yes and accepts No', () => {
  // Replace only the terminal probe; exercise the real prompt and input parser.
  const interactive = functions.replace('[[ -t 0 ]]', 'true');
  for (const [input, code] of [['\n',0],['y\n',0],['n\n',1],['invalid\nyes\n',0]]) {
    const result = spawnSync('bash', ['-c', `set -eu\n${interactive}\nSESSION_YES=0; session_answer "Enable?"`], {input, encoding:'utf8'});
    assert.equal(result.status, code, result.stderr);
  }
});
test('cleanup preserves data and fails before installer removal when helper fails', () => {
  const result = shell(`SESSION_CHOICE=''; SESSION_ROOT=/home/fixture/.codex/sessions; SESSION_CLEAR=clear
PREFIX=/missing-helper
session_cleanup`);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /installation retained for retry/);
  assert.equal(shell("SESSION_CHOICE=preserve; session_cleanup").status, 0);
});
test('configured session paths reject traversal and broad directories', () => {
  for (const root of ['/home/fixture', '/home/fixture/.codex/sessions/..', '/home/fixture/.codex/sessions\nother']) {
    const result = shell(`SESSION_ROOT=${JSON.stringify(root)}; session_validate_root`);
    assert.notEqual(result.status, 0);
  }
  assert.equal(shell('SESSION_ROOT=/home/fixture/.codex/sessions; session_validate_root').status, 0);
});
test('uninstall stops monitor before clearing and removes payload last', () => {
  const uninstall = source.slice(source.indexOf('run_uninstall() {'));
  assert.ok(uninstall.indexOf('systemctl disable --now nosh-guardd.service') < uninstall.indexOf('session_cleanup'));
  assert.ok(uninstall.indexOf('session_cleanup') < uninstall.indexOf('rm -f -- "$deployed_path"'));
});
test('install creates an explicitly enabled tree and refuses ambiguous user identity', (t) => {
  const root = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'nosh-session-config-'));
  t.after(() => fs.rmSync(root, {recursive:true, force:true}));
  const home = path.join(root, 'user');
  fs.mkdirSync(home);
  const session = `${home}/.codex/sessions`;
  const result = shell(`SESSION_CONFIG=${root}/config
SESSION_DROPIN=${root}/dropin
SESSION_ROOT=''; SESSION_CHOICE=enable; SESSION_PATH=${session}; SESSION_YES=1
session_prepare_install
[ -d "$SESSION_ROOT" ]
printf '%s\\n' "$SESSION_ROOT"
`);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.trim(), session);
  // No unattended home guessing when sudo identity is absent.
  const missing = shell("unset SUDO_UID; SESSION_CONFIG=/nonexistent-config; SESSION_CHOICE=enable; SESSION_PATH=''; session_prepare_install");
  assert.notEqual(missing.status, 0);
  assert.match(missing.stderr, /no invoking user/);
  const disabled = shell("SESSION_CONFIG=/nonexistent-config; SESSION_CHOICE=disable; SESSION_PATH=''; session_prepare_install; test -z \"$SESSION_ROOT\"");
  assert.equal(disabled.status, 0, disabled.stderr);
});
