import test from "node:test";
import assert from "node:assert/strict";
import { VaultClientSession, VaultSessionChangedError } from "../apps/web/src/lib/vault-client-session.ts";

const state = (sessionId, isUnlocked = true) => ({ sessionId, isUnlocked, isConfigured: true, idleTimeoutMs: 300000 });

test("maintenance cancellation locks only its own pending or running operation, preserving later sessions",async()=>{
  const saved=Object.getOwnPropertyDescriptor(globalThis,"window");
  try{
    const cases=[
      {current:state("source"),expected:["source"]},
      {current:{...state("running",false),maintenance:{state:"running",format:"v2",operation:"rekey",sourceSessionId:"source"}},expected:["running"]},
      {current:{...state("another-running",false),maintenance:{state:"running",format:"v2",operation:"rekey",sourceSessionId:"another-source"}},expected:[]},
      {current:state("later-unlock"),expected:[]}
    ];
    for(const [index,item] of cases.entries()){
      const calls=[];globalThis.window={passwordManager:{fetchVaultStatus:async()=>item.current,lockVault:async id=>{calls.push(id);return state("locked",false)}}};
      const api=await import(`../apps/web/src/lib/api.ts?maintenance-cancel=${index}`);
      const result=await api.cancelVaultMaintenance("source");assert.deepEqual(calls,item.expected);assert.equal(result.requested,item.expected.length>0);
    }
  }finally{if(saved)Object.defineProperty(globalThis,"window",saved);else delete globalThis.window}
});

test("maintenance observes intermediate generations and refreshes a locked final status", async () => {
  const client = new VaultClientSession(); client.observe(state("source")); let last;client.subscribe(value=>{last=value});
  await client.maintain(async id=>{assert.equal(id,"source");client.observe({...state("closed",false),maintenance:{state:"running",format:"v2",operation:"rekey"}});return state("target",false)},
    async()=>({...state("target",false),maintenance:{state:"ready",format:"v2"}}));
  assert.equal(last.sessionId,"target");assert.equal(last.isUnlocked,false);assert.equal(last.maintenance.state,"ready");
});

test("maintenance status changes notify the view even when the locked generation is unchanged",()=>{
  const client=new VaultClientSession();client.observe({...state("same",false),maintenance:{state:"running",format:"unknown",operation:"recover"}});let calls=0;client.subscribe(()=>calls++);
  client.observe({...state("same",false),maintenance:{state:"recovery-required",format:"unknown",operation:"recover",recoveryOperation:"reset"}});
  assert.equal(calls,2);
});

test("maintenance cannot report success when its final status cannot be verified",async()=>{
  const client=new VaultClientSession();client.observe(state("source"));let last;client.subscribe(value=>{last=value});
  await assert.rejects(client.maintain(async()=>state("target",false),async()=>{throw new Error("unavailable")}),/unavailable/);
  assert.equal(last.isUnlocked,false);
});
function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}

test("detail, generated-password and dialog results from before lock cannot reach a new view", async () => {
  for (const result of [{ password: "synthetic secret" }, { content: "synthetic backup" }, { restoredCount: 1 }]) {
    const client = new VaultClientSession(); client.observe(state("first"));
    const delayed = deferred();
    const pending = client.run(() => delayed.promise, async () => state("second"));
    client.observe(state("locked", false)); client.observe(state("second"));
    delayed.resolve(result);
    await assert.rejects(pending, VaultSessionChangedError);
  }
});

test("a delayed status read or unlock response cannot overwrite a later lock", async () => {
  for (const operation of ["status", "unlock"]) {
    const client = new VaultClientSession(); client.observe(state("first", false));
    const delayed = deferred();
    const pending = operation === "status" ? client.readStatus(() => delayed.promise) : client.change(() => delayed.promise);
    let last;
    client.subscribe((value) => { last = value; });
    client.observe(state("locked-later", false));
    delayed.resolve(state("old-unlocked"));
    await assert.rejects(pending, VaultSessionChangedError);
    assert.equal(last.sessionId, "locked-later");
    assert.equal(last.isUnlocked, false);
  }
});

test("post-response status checks detect a missed lock notification and API restarts", async () => {
  const client = new VaultClientSession(); client.observe(state("first"));
  await assert.rejects(client.run(async () => "synthetic secret", async () => state("process-restarted", false)), VaultSessionChangedError);
  await assert.rejects(client.run(async () => assert.fail("must not execute"), async () => state("first")), VaultSessionChangedError);
});

test("lock initiation immediately invalidates pending results, even before a notification arrives", async () => {
  const client = new VaultClientSession(); client.observe(state("first"));
  const delayed = deferred();
  const pending = client.run(() => delayed.promise, async () => state("first"));
  const lockResponse = deferred();
  const locking = client.change(() => lockResponse.promise);
  delayed.resolve("synthetic secret");
  await assert.rejects(pending, VaultSessionChangedError);
  lockResponse.resolve(state("locked", false));
  await locking;
});

test("the unlock notification and its matching response are accepted; unrelated errors are retained", async () => {
  const client = new VaultClientSession(); client.observe(state("initial", false));
  const opening = client.change(async () => { client.observe(state("unlocked")); return state("unlocked"); });
  await opening;
  assert.equal(await client.run(async (id) => id, async () => state("unlocked")), "unlocked");
  await assert.rejects(client.run(async () => { throw new Error("synthetic validation error"); }, async () => state("unlocked")), /synthetic validation error/);
});

test("an unavailable backend clears the local unlocked view instead of returning an unverified result", async () => {
  const client = new VaultClientSession(); client.observe(state("first"));
  let last;
  client.subscribe((value) => { last = value; });
  await assert.rejects(client.run(async () => "synthetic secret", async () => { throw new Error("offline"); }), VaultSessionChangedError);
  assert.equal(last.isUnlocked, false);
  await client.readStatus(async () => state("first"));
  assert.equal(last.isUnlocked, false);
  await client.change(async () => state("new-unlock"));
  assert.equal(last.isUnlocked, true);
});

test("a new auto-lock time reaches the screen without ending calls in progress", async () => {
  const client = new VaultClientSession(); client.observe({ ...state("same"), autoLockMinutes: 15, idleTimeoutMs: 900000 });
  let last; client.subscribe((value) => { last = value; });
  const disabled = { ...state("same"), autoLockMinutes: null, idleTimeoutMs: null };
  const result = await client.run(async (id) => { assert.equal(id, "same"); return disabled; }, async () => disabled);
  assert.equal(result, disabled, "the call that changed the setting still succeeds");
  assert.equal(last.autoLockMinutes, null);
  assert.equal(last.idleTimeoutMs, null);
});

test("turning the recovery key on or off reaches the screen without ending calls in progress", async () => {
  const client = new VaultClientSession(); client.observe({ ...state("same"), recoveryKey: { enabled: false } });
  let last; client.subscribe((value) => { last = value; });
  for (const recoveryKey of [{ enabled: true, keyId: "11111111" }, { enabled: true, keyId: "22222222" }, { enabled: false }]) {
    const next = { ...state("same"), recoveryKey };
    assert.equal(await client.run(async () => next, async () => next), next);
    assert.deepEqual(last.recoveryKey, recoveryKey);
  }
});

test("a change of Windows Hello reaches the screen without ending calls in progress", async () => {
  const client = new VaultClientSession(); client.observe({ ...state("same"), windowsHello: { state: "off" } });
  let last; client.subscribe((value) => { last = value; });
  for (const windowsHello of [{ state: "on", ready: true, maxAgeHours: 24 }, { state: "on", ready: false, maxAgeHours: 24 }, { state: "on", ready: false, maxAgeHours: null }, { state: "invalid" }]) {
    const next = { ...state("same"), windowsHello };
    assert.equal(await client.run(async () => next, async () => next), next);
    assert.deepEqual(last.windowsHello, windowsHello);
  }
});

test("the master password opens the vault while Windows Hello is still asking, and its later answer is dropped", async () => {
  const client = new VaultClientSession(); client.observe({ ...state("locked"), isUnlocked: false });
  let last; client.subscribe((value) => { last = value; });
  let answer;
  const hello = client.change(() => new Promise((resolve) => { answer = resolve; }));
  await client.change(async () => state("with-password"));
  answer(state("with-hello"));
  await assert.rejects(hello, VaultSessionChangedError);
  assert.equal(last.sessionId, "with-password");
});
