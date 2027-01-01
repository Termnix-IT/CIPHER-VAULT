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
async function withDesktop(name, passwordManager, check) {
  const saved = Object.getOwnPropertyDescriptor(globalThis, "window");
  try {
    globalThis.window = { passwordManager };
    await check(await import(`../apps/web/src/lib/api.ts?${name}`));
  } finally { if (saved) Object.defineProperty(globalThis, "window", saved); else delete globalThis.window; }
}

/** A desktop that holds one session, as the core does: a lock or an unlock starts a new one. */
function fakeDesktop() {
  const desktop = { current: state("open"), calls: [], answers: true };
  const answer = () => desktop.answers ? Promise.resolve(desktop.current) : Promise.reject(new Error("no answer"));
  const start = (kind, id, next) => {
    desktop.calls.push(`${kind} ${id}`);
    if (!desktop.answers) return Promise.reject(new Error("no answer"));
    if (id !== desktop.current.sessionId) return Promise.reject(new Error("sessionChanged"));
    desktop.current = next;
    return Promise.resolve(next);
  };
  desktop.api = {
    fetchVaultStatus: answer,
    lockVault: (id) => start("lock", id, state("locked", false)),
    unlockVault: (_payload, id) => start("unlock", id, state("with-password")),
    unlockWithHello: (id) => desktop.current.isUnlocked ? Promise.reject(new Error("quickUnlockUnavailable")) : start("hello", id, state("with-hello")),
    runVaultMaintenance: () => Promise.reject(new Error("masterPasswordTooShort"))
  };
  return desktop;
}

test("a view locked because the desktop did not answer locks the desktop too, and Windows Hello then opens it", async () => {
  const desktop = fakeDesktop();
  await withDesktop("lost-answer", desktop.api, async (api) => {
    await api.fetchVaultStatus();
    desktop.answers = false;
    api.lockViewLocally();
    await new Promise((resolve) => setTimeout(resolve));
    assert.deepEqual(desktop.calls, ["lock open"]);
    assert.equal(desktop.current.isUnlocked, true, "the request did not arrive");
    desktop.answers = true;
    assert.equal((await api.unlockWithHello()).sessionId, "with-hello");
    assert.deepEqual(desktop.calls, ["lock open", "lock open", "hello locked"]);
    await api.fetchVaultStatus();
    assert.equal(desktop.calls.length, 3, "an open vault is left alone");
  });
});

test("the master password opens the vault after the desktop's lock is settled", async () => {
  const desktop = fakeDesktop();
  await withDesktop("lost-answer-password", desktop.api, async (api) => {
    await api.fetchVaultStatus();
    desktop.answers = false; api.lockViewLocally(); await new Promise((resolve) => setTimeout(resolve)); desktop.answers = true;
    assert.equal((await api.unlockVault({ masterPassword: "synthetic" })).sessionId, "with-password");
    assert.deepEqual(desktop.calls.slice(1), ["lock open", "unlock locked"]);
  });
});

test("maintenance refused before it began leaves the desktop locked like the view", async () => {
  const desktop = fakeDesktop();
  await withDesktop("refused-maintenance", desktop.api, async (api) => {
    await api.fetchVaultStatus();
    await assert.rejects(api.runVaultMaintenance({}), /masterPasswordTooShort/);
    await new Promise((resolve) => setTimeout(resolve));
    assert.deepEqual(desktop.calls, ["lock open"]);
    assert.equal(desktop.current.isUnlocked, false);
  });
});

test("polling locks the desktop after a lost answer without the user, also while the window is hidden", async () => {
  const savedDocument = Object.getOwnPropertyDescriptor(globalThis, "document");
  const desktop = fakeDesktop();
  desktop.api.onVaultState = () => () => undefined;
  try {
    globalThis.document = { visibilityState: "visible", addEventListener() {}, removeEventListener() {} };
    await withDesktop("polling", desktop.api, async (api) => {
      let tick;
      Object.assign(globalThis.window, { setInterval: (action) => { tick = action; return 1; }, clearInterval() {}, addEventListener() {}, removeEventListener() {} });
      const settle = () => new Promise((resolve) => setTimeout(resolve, 5));
      const seen = []; const stop = api.observeVaultStatus((value) => { seen.push(value.isUnlocked); });
      await settle();
      assert.deepEqual([seen, desktop.calls], [[true], []]);
      desktop.answers = false; tick(); await settle();
      assert.equal(seen.at(-1), false);
      assert.equal(desktop.current.isUnlocked, true);
      desktop.answers = true; globalThis.document.visibilityState = "hidden"; tick(); await settle();
      assert.equal(desktop.current.isUnlocked, false, "the lock was sent again");
      const calls = desktop.calls.length;
      tick(); await settle();
      assert.equal(desktop.calls.length, calls, "nothing more is owed");
      stop();
    });
  } finally { if (savedDocument) Object.defineProperty(globalThis, "document", savedDocument); else delete globalThis.document; }
});

test("a lock request that is never answered is given up after five seconds and sent again", async (context) => {
  const desktop = fakeDesktop();
  const lock = desktop.api.lockVault;
  let silent = true;
  desktop.api.lockVault = (id) => silent ? (desktop.calls.push(`lost ${id}`), new Promise(() => undefined)) : lock(id);
  context.mock.timers.enable({ apis: ["setTimeout"] });
  await withDesktop("silent", desktop.api, async (api) => {
    await api.fetchVaultStatus();
    const locking = assert.rejects(api.lockVault(), { code: "statusUnavailable" });
    const waiting = assert.rejects(api.unlockWithHello(), { code: "statusUnavailable" });
    await Promise.resolve();
    assert.deepEqual(desktop.calls, ["lost open"], "Windows Hello waits for the same lock");
    context.mock.timers.tick(5000);
    await Promise.all([locking, waiting]);
    silent = false;
    assert.equal((await api.unlockWithHello()).sessionId, "with-hello");
    assert.deepEqual(desktop.calls, ["lost open", "lock open", "hello locked"]);
  });
});

test("an old operation whose status read fails does not lock a newer session", async () => {
  const client = new VaultClientSession(); client.observe(state("first"));
  let last; client.subscribe((value) => { last = value; });
  let fail;
  const pending = client.run(async () => { throw new Error("synthetic"); }, () => new Promise((_resolve, reject) => { fail = reject; }));
  await new Promise((resolve) => setTimeout(resolve));
  client.observe(state("locked", false)); await client.change(async () => state("second"));
  fail(new Error("no answer"));
  await assert.rejects(pending, VaultSessionChangedError);
  assert.deepEqual([last.sessionId, last.isUnlocked], ["second", true]);
});

test("an unlock waiting for the desktop's lock is given up when that lock fails", async () => {
  const desktop = fakeDesktop();
  await withDesktop("failed-settle", desktop.api, async (api) => {
    await api.fetchVaultStatus();
    desktop.answers = false; api.lockViewLocally(); await new Promise((resolve) => setTimeout(resolve));
    desktop.answers = true; desktop.current = state("locked-by-windows", false);
    await assert.rejects(api.unlockVault({ masterPassword: "synthetic" }), /sessionChanged/);
    assert.equal(desktop.calls.some((call) => call.startsWith("unlock")), false);
  });
});

test("a status read that fails after an unlock does not count against the new session", async () => {
  const client = new VaultClientSession(); client.observe(state("first", false));
  let fail;
  const reading = client.readStatus(() => new Promise((_resolve, reject) => { fail = reject; }));
  await client.change(async () => state("unlocked"));
  fail(new Error("no answer"));
  await assert.rejects(reading, VaultSessionChangedError);
});

test("the desktop is not locked a second time while a lock, an unlock or maintenance is in progress", async () => {
  const client = new VaultClientSession(); client.observe(state("open"));
  assert.equal(client.sessionToLock, null, "an unlocked view");
  client.lockLocally();
  assert.equal(client.sessionToLock, "open");
  for (const kind of ["change", "maintain"]) {
    const delayed = deferred();
    const pending = kind === "change" ? client.change(() => delayed.promise) : client.maintain(() => delayed.promise, async () => state("open"));
    assert.equal(client.sessionToLock, null, kind);
    await client.readStatus(async () => state("open")).catch(() => undefined);
    assert.equal(client.sessionToLock, null, kind);
    delayed.resolve(state("open"));
    await pending;
    assert.equal(client.sessionToLock, "open", kind);
  }
  const final = deferred();
  const maintaining = client.maintain(async () => state("open"), () => final.promise);
  await Promise.resolve(); await Promise.resolve();
  assert.equal(client.sessionToLock, null, "the final status is still being read");
  final.resolve(state("open")); await maintaining;
  client.observe(state("locked", false));
  assert.equal(client.sessionToLock, null, "the desktop locked");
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
