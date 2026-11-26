import test from 'node:test';
import assert from 'node:assert/strict';
import { stopCaptureForReinstall } from '../scripts/nosh-reinstall-burp-stop.mjs';
const captureId = '33333333-3333-4333-8333-333333333333';
test('staged root cleanup stops attached run using stable API before capture cleanup', async () => {
  const calls = [];
  const session = { ownerUid:1001, phase:'dev', profileRunId:'run-id' };
  await stopCaptureForReinstall({captureId, ownerUid:1001, root:'/var/lib/nosh-guard/burp'}, {
    getuid:()=>0, readCapture:async()=>session,
    client:{action:async(...args)=>calls.push(['run', ...args])},
    stopCapture:async(id,context,deps)=>{await deps.stopProfile(session);calls.push(['capture',id]);},
  });
  assert.deepEqual(calls, [['run','run-id','stop'],['capture',captureId]]);
});
test('owner BUILD cleanup uses exact profiling process stopper', async () => {
  let stopped;
  const session = {ownerUid:1001, phase:'build', profileProcess:{pid:42}};
  await stopCaptureForReinstall({captureId,ownerUid:1001,root:'/home/example/.local/state/nosh/burp'}, {
    getuid:()=>1001, readCapture:async()=>session, stopBuild:async value=>{stopped=value;},
    stopCapture:async(id,context,deps)=>deps.stopProfile(session),
  });
  assert.equal(stopped,session);
});
test('root cleanup rejects caller-selected state roots and changed ownership', async () => {
  await assert.rejects(stopCaptureForReinstall({captureId,ownerUid:1001,root:'/tmp/state'}, {getuid:()=>0}), /ownership/);
  await assert.rejects(stopCaptureForReinstall({captureId,ownerUid:1001,root:'/var/lib/nosh-guard/burp'}, {
    getuid:()=>0, readCapture:async()=>({ownerUid:1002}),
    stopCapture:()=>assert.fail('must not stop changed capture'),
  }), /owner changed/);
});
