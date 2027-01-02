// Checks the Tauri app in apps/desktop through its `e2e` build: it refuses to start without a test
// folder or on a folder holding real data, the screen sets up a v2 vault, adds to, locks and unlocks it
// in a temporary folder through the Rust core, saves a backup and restores it into the emptied
// vault, audits it, changes its master password and opens it with the new one. It copies through the
// e2e build's fake clipboard (the user's clipboard is never written), checks that copies expire and that
// screen lock and sleep notifications lock the vault and clear the copy, that a second launch on the same
// folder exits, that closing the window puts it in the tray, where the vault keeps its state, its idle limit
// and its menu's lock, and that with the tray turned off closing locks, clears and exits. A start at sign-in
// stays hidden and locked, and the tray's "アプリを終了", the screen's and Windows ending the session each end
// the app completely. The tray's clicks are sent to its window as Windows sends them, and its menu items
// through the e2e build's marker file, since the real menu would wait for a person. This build is not the setup, so the
// version dialog offers only the releases page and checking for updates does nothing. The call-up shortcut
// is set through the screen and pressed through the e2e build's marker file, so no real key is needed;
// the compact window is resized and its size is kept for the next time. Questions are the app's own
// dialogs, never window.confirm, and a lock answers them with "no". The window keeps
// refusing outside connections, navigation, new windows, downloads it did not make and ungranted
// commands, the updater plugin's own commands included. Only synthetic passwords are used.
// The screen changes language at once, also while locked, and dragging a password is refused until it is turned
// on. Real drags need a person's mouse and are left to a check by hand.
// The recovery key is turned on, reissued, used from the lock screen and turned off, with the e2e build's folder in
// place of the save dialog. Windows Hello is turned on, used and turned off with a stand-in for its prompt (a real
// prompt needs a person and is left to a check by hand).
// Usage: node scripts/verify-tauri-shell.mjs <e2e-exe> <screenshot-directory>
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { connect, powershell, screenshot, sendOsMessage, setSuspended, sleep, startE2eProcess, until } from "./lib/webview-e2e.mjs";

const [exe, screenshotDirectory] = process.argv.slice(2);
if (!exe || !screenshotDirectory) throw new Error("Usage: node scripts/verify-tauri-shell.mjs <e2e-exe> <screenshot-directory>");
mkdirSync(screenshotDirectory, { recursive: true });

const VERSION = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version;
const RELEASE_PAGE = "https://github.com/Termnix-IT/CIPHER-VAULT/releases/latest";
const PASSWORD = "synthetic-shell-check-password";
const BACKUP_PASSPHRASE = "synthetic-shell-backup-passphrase";
const NEW_PASSWORD = "synthetic-shell-changed-password";
const AWAY_ERROR = "osSessionUnavailable";
const CLIPBOARD_CLEAR_AFTER_MS = 30000;
// The messages Windows sends for a screen lock and for sleep (WM_WTSSESSION_CHANGE, WM_POWERBROADCAST).
const WM_POWERBROADCAST = 0x218, WM_WTSSESSION_CHANGE = 0x2b1;
const OS_SCENARIOS = [
  { name: "screenLock", away: [WM_WTSSESSION_CHANGE, 7], awayReason: "screen-lock", back: [WM_WTSSESSION_CHANGE, 8], backReason: "screen-unlock" },
  { name: "suspend", away: [WM_POWERBROADCAST, 4], awayReason: "suspend", back: [WM_POWERBROADCAST, 7], backReason: "resume" },
  { name: "suspendAutomaticResume", away: [WM_POWERBROADCAST, 4], awayReason: "suspend", back: [WM_POWERBROADCAST, 0x12], backReason: "resume" }
];
const PORT = 9341;
const settle = (page, expression) => page.evaluate(`Promise.resolve().then(() => ${expression}).then((value) => ({ value }), (error) => ({ error: String(error?.message ?? error) }))`);
const status = (page) => page.evaluate("window.passwordManager.fetchVaultStatus()");
const screenHas = (page, text) => page.evaluate(`document.body.innerText.includes(${JSON.stringify(text)})`);
const click = (page, selector) => page.evaluate(`document.querySelector(${JSON.stringify(selector)}).click()`);
const menu = (page, group, item) => page.evaluate(`(() => {
  document.querySelector(${JSON.stringify(`.app-menu-trigger[aria-label="${group}"]`)}).click();
  return new Promise((resolve) => setTimeout(() => {
    // The label is compared without its shortcut hint.
    [...document.querySelectorAll(".app-menu-item")].find((node) => [...node.childNodes].filter((child) => !child.classList?.contains("app-menu-shortcut")).map((child) => child.textContent).join("").endsWith(${JSON.stringify(item)})).click();
    resolve(true);
  }, 100));
})()`);
const ALT = 1, CTRL = 2, SHIFT = 8;
/** A shortcut as the keyboard sends it: rawKeyDown types nothing, as with Ctrl held. */
async function press(page, code, key, keyCode, modifiers) {
  await page.send("Input.dispatchKeyEvent", { type: "rawKeyDown", modifiers, key, code, windowsVirtualKeyCode: keyCode });
  await page.send("Input.dispatchKeyEvent", { type: "keyUp", modifiers, key, code, windowsVirtualKeyCode: keyCode });
}
/** Sets a select the way a person does, so React sees the change. */
const choose = (page, selector, value) => page.evaluate(`(() => {
  const select = document.querySelector(${JSON.stringify(selector)});
  Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(select, ${JSON.stringify(value)});
  select.dispatchEvent(new Event("change", { bubbles: true }));
})()`);
// The tray icon's callback (WM_APP + 1) as Windows sends it with NOTIFYICON_VERSION_4: the event in the
// low word of lParam, the icon's id in the high word.
// The settings' switch for closing to the tray.
const TRAY_SWITCH = '.settings-dialog input[aria-labelledby="settings-tray-label"]';
/** Shows one category of the open settings: security, display or window. */
const settingsTab = (page, name) => click(page, `.settings-dialog[open] #settings-tab-${name}`);
const settingsSay = (page, text) => page.evaluate(`document.querySelector(".settings-dialog[open] .settings-status")?.innerText.includes(${JSON.stringify(text)}) ?? false`);
async function closeSettings(page, label = "閉じる") {
  await click(page, `.settings-dialog button[aria-label="${label}"]`);
  await until("the settings closed", () => page.evaluate(`!document.querySelector("dialog[open]")`));
}
const TRAY_DOUBLE_CLICK = [0x8001, 0, (1 << 16) | 0x203];
const WM_ENDSESSION = 0x16;
/** Whether a process shows its main window, found by its title among its top-level windows. */
const windowShown = (pid) => powershell(`Add-Type -Namespace E2E -Name Find -MemberDefinition '
    public delegate bool EnumProc(System.IntPtr w, System.IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc f, System.IntPtr l);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(System.IntPtr w, out uint p);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(System.IntPtr w);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(System.IntPtr w, System.Text.StringBuilder s, int n);'
  $script:found = $false
  [void][E2E.Find]::EnumWindows({ param($h, $l) $p = 0; [void][E2E.Find]::GetWindowThreadProcessId($h, [ref]$p)
    $t = New-Object System.Text.StringBuilder 64; [void][E2E.Find]::GetWindowText($h, $t, 64)
    if ($p -eq ${pid} -and [E2E.Find]::IsWindowVisible($h) -and $t.ToString() -eq "CIPHER VAULT") { $script:found = $true; return $false }
    $true }, [System.IntPtr]::Zero)
  $script:found`) === "True";
const lockScreenShown = (page) => page.evaluate(`!!document.querySelector('input[aria-label="マスターパスワード"]')`);

async function type(page, selector, text) {
  assert.equal(await page.evaluate(`(() => { const input = document.querySelector(${JSON.stringify(selector)}); if (!input) return false; input.focus(); input.select(); return true; })()`), true, `${selector} is on screen`);
  await page.send("Input.insertText", { text });
}
const field = (label) => `[...document.querySelectorAll(".editor-field")].find((node) => node.querySelector(".form-label")?.firstChild?.textContent === ${JSON.stringify(label)})?.querySelector("input, textarea")`;
async function fill(page, label, text) {
  assert.equal(await page.evaluate(`(() => { const input = ${field(label)}; if (!input) return false; input.focus(); input.select(); return true; })()`), true, `the field ${label} is on screen`);
  await page.send("Input.insertText", { text });
}

async function submitPassword(page, password, confirm) {
  await until("the lock screen", () => lockScreenShown(page));
  // The screen polls the session every second, and a stale session id would be refused.
  await sleep(1500);
  await type(page, 'input[aria-label="マスターパスワード"]', password);
  if (confirm) await type(page, 'input[aria-label="マスターパスワードをもう一度入力"]', password);
  await click(page, 'button[type="submit"]');
}

/** The app must exit before opening a window when the folder is missing or holds real data. */
function startupRefusals(base) {
  const refusedWith = (environment) => {
    const run = spawnSync(exe, [], { env: { ...process.env, CIPHER_VAULT_DATA_DIR: "", ...environment }, encoding: "utf8", timeout: 20000 });
    return { exitCode: run.status, stderr: run.stderr.trim() };
  };
  const roaming = path.join(base, "roaming");
  const inAppData = path.join(roaming, "CIPHER VAULT", "data");
  const releaseData = path.join(base, "release", "data");
  mkdirSync(inAppData, { recursive: true });
  mkdirSync(releaseData, { recursive: true });
  const result = {
    unset: refusedWith({ CIPHER_VAULT_DATA_DIR: undefined }),
    relative: refusedWith({ CIPHER_VAULT_DATA_DIR: "relative-folder" }),
    missing: refusedWith({ CIPHER_VAULT_DATA_DIR: path.join(base, "missing") }),
    appData: refusedWith({ CIPHER_VAULT_DATA_DIR: inAppData, APPDATA: roaming }),
    releaseData: refusedWith({ CIPHER_VAULT_DATA_DIR: releaseData })
  };
  for (const [name, refusal] of Object.entries(result)) {
    assert.equal(refusal.exitCode, 2, `${name}: ${refusal.stderr}`);
    assert.match(refusal.stderr, /CIPHER_VAULT_DATA_DIR/, name);
  }
  assert.deepEqual(readdirSync(inAppData), [], "nothing is written to a refused folder");
  assert.deepEqual(readdirSync(releaseData), []);
  return result;
}

/** Starts the app once more on the test folder, runs `act` and waits for the app to end by itself. */
async function briefRun(port, args, act) {
  const run = startE2eProcess(exe, port, { CIPHER_VAULT_E2E_DEBUG_PORT: String(port), CIPHER_VAULT_E2E_PROFILE: path.join(base, `profile-${port}`),
    CIPHER_VAULT_DATA_DIR: data, CIPHER_VAULT_E2E_DOWNLOADS: downloads, CIPHER_VAULT_E2E_TRAY_FILE: trayFile, CIPHER_VAULT_E2E_HELLO: helloAnswer }, args);
  let runPage;
  try {
    runPage = await connect(port);
    await until("the screen", () => runPage.evaluate(`document.readyState === "complete" && !!window.passwordManager`));
    await until("the tray", () => run.events.some((event) => event.startsWith("tray-window ")));
    const outcome = await act(runPage, run);
    await until("the app to exit", () => run.child.exitCode !== null);
    const reports = [...new Set(run.events.filter((event) => /^(vault-locked|clipboard-clear|tray-command|quit-requested|tray-removed|exit-complete)/.test(event)))];
    return { ...outcome, exitCode: run.child.exitCode, reports };
  } catch (error) {
    console.error(JSON.stringify({ port, stderr: run.errors.join(""), events: run.events }));
    throw error;
  } finally {
    runPage?.close();
    run.child.kill();
    await until("the app to exit", () => run.child.exitCode !== null || run.child.signalCode !== null).catch(() => undefined);
  }
}

// A fresh WebView2 profile and vault folder for each run, so the check never touches a real install.
const base = mkdtempSync(path.join(tmpdir(), "cipher-vault-e2e-"));
// What the stand-in for the Windows Hello prompt answers.
const helloAnswer = path.join(base, "hello-answer");
writeFileSync(helloAnswer, "notSetUp");
const profile = path.join(base, "profile");
const data = path.join(base, "data");
const downloads = path.join(base, "downloads");
const summonFile = path.join(base, "summon");
const trayFile = path.join(base, "tray");
mkdirSync(data);
mkdirSync(downloads);
// The texts looked for below are Japanese, whatever the language of the Windows that runs the check.
writeFileSync(path.join(data, "window-prefs.json"), JSON.stringify({ language: "ja" }));
const result = { startupRefusals: startupRefusals(base) };
const { child, events, errors } = startE2eProcess(exe, PORT, { CIPHER_VAULT_E2E_DEBUG_PORT: String(PORT), CIPHER_VAULT_E2E_PROFILE: profile, CIPHER_VAULT_DATA_DIR: data, CIPHER_VAULT_E2E_DOWNLOADS: downloads, CIPHER_VAULT_E2E_SUMMON_FILE: summonFile, CIPHER_VAULT_E2E_HELLO: helloAnswer, CIPHER_VAULT_E2E_TRAY_FILE: trayFile });
let page;
try {
  page = await connect(PORT);
  await until("the screen", () => page.evaluate(`document.readyState === "complete" && document.title === "CIPHER VAULT" && !!window.passwordManager`));

  // ---- The vault, through the screen
  const initial = await status(page);
  assert.equal(initial.isConfigured, false);
  assert.equal(initial.isUnlocked, false);
  // No vault and no setting yet: the original five minutes. Setup writes fifteen (checked below).
  assert.deepEqual({ minutes: initial.autoLockMinutes, idleTimeoutMs: initial.idleTimeoutMs }, { minutes: 5, idleTimeoutMs: 300000 });
  await submitPassword(page, PASSWORD, true);
  await until("the unlocked screen", async () => !(await lockScreenShown(page)) && (await status(page)).isUnlocked);
  result.setUp = true;

  await click(page, ".sidebar-add");
  await until("the new form", () => page.evaluate(`!!(${field("サービス")})`));
  await fill(page, "サービス", "画面で追加");
  await fill(page, "ログインID", "synthetic-shell-id");
  await page.evaluate(`[...document.querySelectorAll(".vault-detail button")].find((node) => node.textContent.trim() === "生成").click()`);
  await until("the generated password", () => page.evaluate(`${field("パスワード")}.value.length === 20`));
  const generated = await page.evaluate(`${field("パスワード")}.value`);
  await click(page, ".editor-save-btn");
  await until("the saved entry", () => screenHas(page, "画面で追加"));
  const { sessionId } = await status(page);
  const listed = (await page.evaluate(`window.passwordManager.fetchEntries(${JSON.stringify(sessionId)})`)).items;
  assert.equal(listed.length, 1);
  assert.equal(listed[0].serviceName, "画面で追加");
  assert.equal("password" in listed[0], false, "the list never carries the password");
  const stored = await page.evaluate(`window.passwordManager.fetchEntry(${JSON.stringify(listed[0].id)}, ${JSON.stringify(sessionId)})`);
  assert.equal(stored.password, generated);
  result.createdThroughForm = true;
  await sleep(500);
  await screenshot(page, screenshotDirectory, "tauri-shell-unlocked");

  await page.evaluate(`window.passwordManager.lockVault(${JSON.stringify(sessionId)})`);
  await until("the lock screen", () => lockScreenShown(page));
  result.lockReason = (await status(page)).lockReason;
  assert.equal(result.lockReason, "manual");
  result.readAfterLock = await settle(page, `window.passwordManager.fetchEntries(${JSON.stringify(sessionId)})`);
  assert.ok(result.readAfterLock.error, "the old session must not read after the lock");

  await submitPassword(page, "synthetic-wrong-password", false);
  await until("the refusal", () => screenHas(page, "マスターパスワードが正しくありません"));
  // The field is marked, and the eye shows what was typed only on its second press, until it changes.
  const typed = () => page.evaluate(`(() => { const input = document.querySelector('.cipher-form input[name="master"]'); return [input.type, input.getAttribute("aria-invalid")]; })()`);
  result.lockEye = [await typed()];
  for (let press = 0; press < 2; press += 1) { await click(page, ".cipher-form .password-visibility-btn"); await sleep(100); result.lockEye.push((await typed())[0]); }
  await type(page, '.cipher-form input[name="master"]', "x");
  await until("the password hidden again and the refusal gone", async () => (await typed()).join() === "password," && !await screenHas(page, "マスターパスワードが正しくありません"));
  assert.deepEqual(result.lockEye, [["password", "true"], "password", "text"]);
  result.wrongPassword = "マスターパスワードが正しくありません";
  await submitPassword(page, PASSWORD, false);
  await until("the unlocked list", async () => !(await lockScreenShown(page)) && (await screenHas(page, "画面で追加")));
  result.unlockedAgain = true;

  // Setup made a v2 vault in the test folder, selected by its pointer, with no legacy file, and
  // neither the password nor the names are stored as plain text.
  const vaultFiles = () => readdirSync(data, { recursive: true }).map((name) => path.join(data, name)).filter((file) => statSync(file).isFile());
  assert.ok(vaultFiles().some((file) => path.basename(file) === "vault-current.json"), "the v2 vault is selected");
  assert.equal(vaultFiles().some((file) => path.basename(file) === "password-manager.db"), false, "no legacy file is made");
  result.passwordInPlainText = vaultFiles().some((file) => ["synthetic-shell-id", "画面で追加", generated].some((text) => readFileSync(file).includes(Buffer.from(text))));
  assert.equal(result.passwordInPlainText, false);

  // ---- A backup, saved through the screen and restored into the emptied vault
  await menu(page, "ツール", "バックアップ");
  await until("the backup dialog", () => page.evaluate(`!!document.querySelector("#backup-export")`));
  await type(page, "#backup-export label:nth-of-type(1) input", BACKUP_PASSPHRASE);
  await type(page, "#backup-export label:nth-of-type(2) input", BACKUP_PASSPHRASE);
  // The master password is needed too, and a wrong one keeps what was typed for the backup.
  await type(page, '#backup-export input[name="backup-master"]', "synthetic-wrong-password");
  await click(page, 'button[form="backup-export"]');
  await until("the refusal", () => screenHas(page, "マスターパスワードが正しくありません"));
  assert.deepEqual(readdirSync(downloads), []);
  await type(page, '#backup-export input[name="backup-master"]', PASSWORD);
  await click(page, 'button[form="backup-export"]');
  await until("the saved backup", () => events.includes("download-finished true"));
  const [backupName] = readdirSync(downloads);
  assert.match(backupName, /^CIPHER-VAULT-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z\.cvault$/);
  const backupFile = readFileSync(path.join(downloads, backupName), "utf8");
  const envelope = JSON.parse(backupFile);
  assert.equal(envelope.format, "CIPHER-VAULT");
  assert.equal(envelope.version, 1);
  assert.equal(backupFile.includes(generated) || backupFile.includes("synthetic-shell-id"), false, "the backup is encrypted");
  assert.equal(await screenHas(page, "ファイルの保存を始めました"), true);
  result.backupSaved = { version: envelope.version, name: "CIPHER-VAULT-<time>.cvault" };
  await screenshot(page, screenshotDirectory, "tauri-shell-backup");
  // An open dialog blocks the rest of the screen, the menus included, but not the window buttons of
  // the title bar, and Escape still closes it.
  result.dialogBlocking = await page.evaluate(`({
    menus: !!document.querySelector(".app-menu-bar").closest("[inert]"),
    list: !!document.querySelector(".vault-sidebar").closest("[inert]"),
    windowButtons: !!document.querySelector(".window-controls").closest("[inert]"),
    dialog: !!document.querySelector("dialog[open]").closest("[inert]")
  })`);
  assert.deepEqual(result.dialogBlocking, { menus: true, list: true, windowButtons: false, dialog: false });
  await page.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await page.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await until("the closed dialog", () => page.evaluate(`!document.querySelector("dialog[open]") && !document.querySelector("[inert]") && !document.querySelector(".modal-backdrop")`));

  // A download the screen did not make is refused and nothing is saved. A data: link is stopped by
  // the navigation guard before WebView2 starts a download; the download guard covers the rest.
  await page.evaluate(`(() => { const anchor = document.createElement("a"); anchor.href = "data:application/octet-stream,x"; anchor.download = "other.cvault"; document.body.append(anchor); anchor.click(); anchor.remove(); })()`);
  await sleep(1500);
  assert.deepEqual(readdirSync(downloads), [backupName]);
  // Whichever guard stops it, only the backup finished saving; a download the guard refused ends as unsaved.
  assert.equal(events.filter((event) => event === "download-finished true").length, 1);
  assert.equal(events.filter((event) => event === "download-finished false").length, events.filter((event) => event === "download-refused").length);
  result.otherDownloadRefused = true;

  const unlocked = await status(page);
  await page.evaluate(`window.passwordManager.deleteEntry(${JSON.stringify(listed[0].id)}, ${JSON.stringify(unlocked.sessionId)})`);
  await menu(page, "項目", "一覧を更新");
  await until("the emptied list", async () => !(await screenHas(page, "画面で追加")));
  await menu(page, "ツール", "バックアップ");
  await until("the backup dialog", () => page.evaluate(`!!document.querySelector("#backup-export")`));
  await page.evaluate(`[...document.querySelectorAll('[role="tab"]')].find((node) => node.textContent === "読み込む").click()`);
  await until("the restore form", () => page.evaluate(`!!document.querySelector("#backup-restore")`));
  const { result: input } = await page.send("Runtime.evaluate", { expression: `document.querySelector('#backup-restore input[type="file"]')` });
  await page.send("DOM.setFileInputFiles", { objectId: input.objectId, files: [path.join(downloads, backupName)] });
  await type(page, '#backup-restore input[type="password"]', "synthetic-wrong-backup-phrase");
  await until("the restore button", () => page.evaluate(`!document.querySelector('button[form="backup-restore"]').disabled`));
  await click(page, 'button[form="backup-restore"]');
  await until("the wrong passphrase", () => screenHas(page, "パスフレーズが違うか、バックアップファイルが破損しています"));
  await type(page, '#backup-restore input[type="password"]', BACKUP_PASSPHRASE);
  await click(page, 'button[form="backup-restore"]');
  await until("the restore", () => screenHas(page, "1件を読み込みました。"));
  await click(page, 'dialog[open] button[aria-label="閉じる"]');
  await until("the restored entry", () => screenHas(page, "画面で追加"));
  const restoredSession = (await status(page)).sessionId;
  const [restored] = (await page.evaluate(`window.passwordManager.fetchEntries(${JSON.stringify(restoredSession)})`)).items;
  assert.equal(restored.id, listed[0].id);
  assert.equal((await page.evaluate(`window.passwordManager.fetchEntry(${JSON.stringify(restored.id)}, ${JSON.stringify(restoredSession)})`)).password, generated);
  result.restoredThroughScreen = true;
  result.restoreIntoFullVault = await settle(page, `window.passwordManager.restoreBackup({ passphrase: ${JSON.stringify(BACKUP_PASSPHRASE)}, content: ${JSON.stringify(backupFile)} }, ${JSON.stringify(restoredSession)})`);
  assert.deepEqual(result.restoreIntoFullVault, { error: "restoreRequiresEmptyVault" });

  // ---- The audit, through the screen. The generated password is strong and unique, and the entry has no URL.
  await menu(page, "ツール", "パスワードの点検");
  await until("the audit", () => page.evaluate(`document.querySelector(".audit-score strong")?.textContent === "100"`));
  result.audit = await page.evaluate(`window.passwordManager.auditVault(${JSON.stringify(restoredSession)})`);
  assert.equal(result.audit.total, 1);
  assert.deepEqual(result.audit.counts, { weak: 0, duplicate: 0, oldPassword: 0, missingUrl: 1, staleEntry: 0 });
  assert.equal(JSON.stringify(result.audit).includes(generated), false, "the audit never carries a password");
  result.audit = { score: result.audit.score, total: result.audit.total, counts: result.audit.counts };
  await screenshot(page, screenshotDirectory, "tauri-shell-audit");
  await click(page, 'dialog[open] button[aria-label="閉じる"]');

  // ---- A new master password, through the screen. The vault locks and opens with the new password only.
  await menu(page, "ツール", "マスターパスワードを変更…");
  await until("the maintenance form", () => page.evaluate(`!!document.querySelector("#maintenance-form")`));
  const maintenanceField = (index) => `#maintenance-form .maintenance-fields label:nth-of-type(${index}) input`;
  for (const [index, text] of [PASSWORD, NEW_PASSWORD, NEW_PASSWORD, BACKUP_PASSPHRASE, BACKUP_PASSPHRASE].entries()) {
    await type(page, maintenanceField(index + 1), text);
  }
  await click(page, 'button[form="maintenance-form"]');
  await until("the new password", () => screenHas(page, "変更しました。新しいマスターパスワードで開いてください。"), 120000);
  const rekeyed = await status(page);
  assert.deepEqual({ isUnlocked: rekeyed.isUnlocked, maintenance: rekeyed.maintenance }, { isUnlocked: false, maintenance: { state: "ready", format: "v2" } });
  await screenshot(page, screenshotDirectory, "tauri-shell-rekeyed");
  await click(page, '.vault-maintenance-dialog button[aria-label="閉じる"]');
  await submitPassword(page, PASSWORD, false);
  await until("the refusal of the old password", () => screenHas(page, "マスターパスワードが正しくありません"));
  await submitPassword(page, NEW_PASSWORD, false);
  await until("the list after the new password", async () => !(await lockScreenShown(page)) && (await screenHas(page, "画面で追加")));
  const rekeyedSession = (await status(page)).sessionId;
  const [carried] = (await page.evaluate(`window.passwordManager.fetchEntries(${JSON.stringify(rekeyedSession)})`)).items;
  assert.equal((await page.evaluate(`window.passwordManager.fetchEntry(${JSON.stringify(carried.id)}, ${JSON.stringify(rekeyedSession)})`)).password, generated);
  result.rekeyedThroughScreen = { passwordInPlainText: vaultFiles().some((file) => readFileSync(file).includes(Buffer.from(generated))) };
  assert.equal(result.rekeyedThroughScreen.passwordInPlainText, false);

  // ---- The title bar shows icons only, each named for tooltips and screen readers; only the lock also has its name on it.
  result.titleBar = await page.evaluate(`({
    text: document.querySelector(".app-titlebar").innerText.trim(),
    names: [...document.querySelectorAll(".app-menu-bar button")].map((node) => node.getAttribute("aria-label"))
  })`);
  assert.deepEqual(result.titleBar, { text: "ロック", names: ["一覧をアイコンだけにする", "項目", "表示", "ツール", "バージョンと更新", "ロック"] });

  // ---- An icon set through the screen is kept encrypted inside its entry, and the list shows it.
  const row = `button[data-entry-id="${carried.id}"]`;
  await click(page, row);
  await until("the selected entry", () => page.evaluate(`document.querySelector(".inspector-title")?.textContent === "画面で追加"`));
  await click(page, ".inspector-icon");
  await until("the icon editor", () => page.evaluate(`!!document.querySelector(".icon-picker")`));
  await page.evaluate(`[...document.querySelectorAll('.icon-picker [role="tab"]')].find((node) => node.textContent === "記号").click()`);
  await until("the symbols", () => page.evaluate(`!!document.querySelector('.icon-picker-symbol[aria-label="銀行"]')`));
  await click(page, '.icon-picker-symbol[aria-label="銀行"]');
  await page.evaluate(`[...document.querySelectorAll(".icon-picker-actions button")].find((node) => node.textContent === "保存").click()`);
  await until("the saved icon", () => page.evaluate(`!document.querySelector(".icon-picker") && !!document.querySelector(${JSON.stringify(`${row} .entry-badge--colored svg`)})`));
  const iconSession = (await status(page)).sessionId;
  result.entryIcon = (await page.evaluate(`window.passwordManager.fetchEntries(${JSON.stringify(iconSession)})`)).items.find((item) => item.id === carried.id).icon;
  assert.deepEqual(result.entryIcon, { kind: "symbol", symbol: "bank", color: "teal" });
  assert.equal(vaultFiles().some((file) => path.basename(file) === "entry-icons.json"), false, "no icon file beside the vault");
  // Quoted, as the entry's JSON holds it: base64 has no quotes, so no ciphertext can spell this by chance.
  const iconLeaks = vaultFiles().flatMap((file) => ['"teal"', "画面で追加"].filter((text) => readFileSync(file).includes(Buffer.from(text))).map((text) => `${path.basename(file)}: ${text}`));
  assert.deepEqual(iconLeaks, [], "the icon is encrypted");
  result.entryIconRefusals = {
    svgImage: await settle(page, `window.passwordManager.setEntryIcon(${JSON.stringify(carried.id)}, { kind: "image", image: "data:image/svg+xml;base64,PHN2Zz4=" }, ${JSON.stringify(iconSession)})`),
    unknownEntry: await settle(page, `window.passwordManager.setEntryIcon("missing", { kind: "letter", color: "red" }, ${JSON.stringify(iconSession)})`)
  };
  assert.deepEqual(result.entryIconRefusals, { svgImage: { error: "iconInvalid" }, unknownEntry: { error: "entryNotFound" } });

  // An icon saved while the item is being edited leaves what was typed in the form.
  await click(page, '.inspector-actions button[aria-label="編集"]');
  await until("the form", () => page.evaluate(`!!(${field("サービス")})`));
  await fill(page, "サービス", "書きかけの名前");
  await click(page, ".inspector-icon");
  await until("the icon editor", () => page.evaluate(`!!document.querySelector(".icon-picker")`));
  await page.evaluate(`document.querySelector('.icon-picker-color:not([aria-checked="true"])').click()`);
  await until("the changed icon", () => page.evaluate(`!document.querySelector(".icon-picker-actions .btn--primary").disabled`));
  await click(page, ".icon-picker-actions .btn--primary");
  await until("the icon editor closed", () => page.evaluate(`!document.querySelector(".icon-picker")`));
  await sleep(300);
  result.draftAfterIcon = await page.evaluate(`(${field("サービス")})?.value ?? null`);
  assert.equal(result.draftAfterIcon, "書きかけの名前");
  await page.evaluate(`[...document.querySelectorAll(".editor-actions button")].find((node) => node.textContent.trim() === "キャンセル").click()`);
  await until("the question", () => page.evaluate(`!!document.querySelector(".confirm-dialog[open]")`));
  await click(page, ".confirm-dialog[open] .btn--danger");
  await until("the details again", () => page.evaluate(`!document.querySelector(".editor-save-btn")`));

  // ---- The list pane folds to one column of icons from the title bar and remembers it.
  await click(page, '.app-menu-bar button[aria-label="一覧をアイコンだけにする"]');
  await until("the folded list", () => page.evaluate(`!!document.querySelector(".cipher-dashboard--collapsed") && !document.querySelector(".entry-info") && document.querySelector(${JSON.stringify(row)}).getAttribute("data-tooltip") === "画面で追加"`));
  // The pane narrows in a short animation.
  await until("the narrow pane", () => page.evaluate(`document.querySelector(".vault-sidebar").getBoundingClientRect().width <= 64`));
  await screenshot(page, screenshotDirectory, "tauri-shell-folded");
  result.foldedList = await page.evaluate(`({ saved: localStorage.getItem("cipher-vault.sidebar-collapsed"), width: document.querySelector(".vault-sidebar").getBoundingClientRect().width, resizer: !!document.querySelector(".pane-resizer") })`);
  assert.deepEqual(result.foldedList, { saved: "true", width: result.foldedList.width, resizer: false });
  assert.ok(result.foldedList.width <= 64, "the folded pane is narrow");
  await click(page, '.app-menu-bar button[aria-label="一覧を広げる"]');
  await until("the full list", () => page.evaluate(`!document.querySelector(".cipher-dashboard--collapsed") && !!document.querySelector(".entry-info")`));
  // The pane's edge moves with the keyboard as with the pointer, and the width is kept.
  await page.evaluate(`document.querySelector(".pane-resizer").focus()`);
  await page.send("Input.dispatchKeyEvent", { type: "keyDown", key: "ArrowRight", code: "ArrowRight", windowsVirtualKeyCode: 39 });
  await page.send("Input.dispatchKeyEvent", { type: "keyUp", key: "ArrowRight", code: "ArrowRight", windowsVirtualKeyCode: 39 });
  await until("the wider pane", () => page.evaluate(`localStorage.getItem("cipher-vault.sidebar-width") === "296"`));
  // A narrow window shows the widest list narrower, so the detail keeps 440px, and keeps the saved width.
  await page.send("Input.dispatchKeyEvent", { type: "keyDown", key: "End", code: "End", windowsVirtualKeyCode: 35 });
  await page.send("Input.dispatchKeyEvent", { type: "keyUp", key: "End", code: "End", windowsVirtualKeyCode: 35 });
  await until("the widest pane", () => page.evaluate(`localStorage.getItem("cipher-vault.sidebar-width") === "440"`));
  const paneAt = async (width) => {
    await page.send("Emulation.setDeviceMetricsOverride", { width, height: 560, deviceScaleFactor: 1, mobile: false });
    await sleep(400);
    return page.evaluate(`({ list: document.querySelector(".vault-sidebar").getBoundingClientRect().width, detail: document.querySelector(".vault-detail").getBoundingClientRect().width,
      max: document.querySelector(".pane-resizer").getAttribute("aria-valuemax"), saved: localStorage.getItem("cipher-vault.sidebar-width") })`);
  };
  result.paneInNarrowWindow = { at720: await paneAt(720), at880: await paneAt(880) };
  await page.send("Emulation.clearDeviceMetricsOverride");
  assert.deepEqual(result.paneInNarrowWindow, { at720: { list: 280, detail: 440, max: "280", saved: "440" }, at880: { list: 440, detail: 440, max: "440", saved: "440" } });
  await page.evaluate(`localStorage.removeItem("cipher-vault.sidebar-width")`);

  // ---- The clipboard and the OS. Only the vault-locked and clipboard reports are compared.
  const osWindow = events.find((event) => event.startsWith("os-window ")).split(" ")[1];

  // ---- The window opens at 960x680, or smaller on a work area that cannot hold it. Its 720x560
  // minimum applies only while the user drags its edge, which this check cannot do; it is checked by hand.
  const initialSize = powershell(`Add-Type -Namespace E2E -Name Size -MemberDefinition '
      [DllImport("user32.dll")] public static extern bool GetClientRect(System.IntPtr w, out RECT r);
      [DllImport("user32.dll")] public static extern uint GetDpiForWindow(System.IntPtr w);
      public struct RECT { public int Left, Top, Right, Bottom; }'
    $w = (Get-Process -Id ${child.pid}).MainWindowHandle
    $s = [E2E.Size]::GetDpiForWindow($w) / 96
    $r = New-Object E2E.Size+RECT; [void][E2E.Size]::GetClientRect($w, [ref]$r)
    "$([math]::Round($r.Right / $s)) $([math]::Round($r.Bottom / $s))"`).split(" ").map(Number);
  result.initialWindowSize = initialSize;
  assert.equal(initialSize[0], 960, "the default width");
  assert.ok(initialSize[1] >= 560 && initialSize[1] <= 680, "the default height, or the work area's");
  // ---- Usability: the auto-lock setting, favorites, recent use, the URL, the shortcuts and the compact layout.
  // The window's client size in logical pixels, and whether it is kept above other windows.
  // The window is found by its title among the process's visible top-level windows, because MainWindowHandle
  // can name another visible window of the same process.
  const windowState = () => powershell(`Add-Type -Namespace E2E -Name State -MemberDefinition '
      public delegate bool EnumProc(System.IntPtr w, System.IntPtr l);
      [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc f, System.IntPtr l);
      [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(System.IntPtr w, out uint p);
      [DllImport("user32.dll")] public static extern bool IsWindowVisible(System.IntPtr w);
      [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(System.IntPtr w, System.Text.StringBuilder s, int n);
      [DllImport("user32.dll")] public static extern bool GetClientRect(System.IntPtr w, out RECT r);
      [DllImport("user32.dll")] public static extern uint GetDpiForWindow(System.IntPtr w);
      [DllImport("user32.dll")] public static extern int GetWindowLong(System.IntPtr w, int i);
      [DllImport("user32.dll")] public static extern System.IntPtr GetForegroundWindow();
      public struct RECT { public int Left, Top, Right, Bottom; }'
    $script:w = [System.IntPtr]::Zero
    [void][E2E.State]::EnumWindows({ param($h, $l) $p = 0; [void][E2E.State]::GetWindowThreadProcessId($h, [ref]$p)
      $t = New-Object System.Text.StringBuilder 64; [void][E2E.State]::GetWindowText($h, $t, 64)
      if ($p -eq ${child.pid} -and [E2E.State]::IsWindowVisible($h) -and $t.ToString() -eq "CIPHER VAULT") { $script:w = $h; return $false }
      $true }, [System.IntPtr]::Zero)
    $w = $script:w
    $s = [E2E.State]::GetDpiForWindow($w) / 96
    $r = New-Object E2E.State+RECT; [void][E2E.State]::GetClientRect($w, [ref]$r)
    "$([math]::Round($r.Right / $s)) $([math]::Round($r.Bottom / $s)) $((([E2E.State]::GetWindowLong($w, -20)) -band 8) -ne 0) $([E2E.State]::GetForegroundWindow() -eq $w)"`).split(" ");
  // Resizes the window from outside. Unlike dragging its edge, this skips the app's minimum and maximum,
  // so only sizes inside them are used here.
  const resizeWindow = (width, height) => powershell(`Add-Type -Namespace E2E -Name Resize -MemberDefinition '
      public delegate bool EnumProc(System.IntPtr w, System.IntPtr l);
      [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc f, System.IntPtr l);
      [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(System.IntPtr w, out uint p);
      [DllImport("user32.dll")] public static extern bool IsWindowVisible(System.IntPtr w);
      [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(System.IntPtr w, System.Text.StringBuilder s, int n);
      [DllImport("user32.dll")] public static extern uint GetDpiForWindow(System.IntPtr w);
      [DllImport("user32.dll")] public static extern bool SetWindowPos(System.IntPtr w, System.IntPtr a, int x, int y, int cx, int cy, uint f);
      [DllImport("user32.dll")] public static extern bool GetWindowRect(System.IntPtr w, out RECT r);
      [DllImport("user32.dll")] public static extern bool GetClientRect(System.IntPtr w, out RECT r);
      public struct RECT { public int Left, Top, Right, Bottom; }'
    $script:w = [System.IntPtr]::Zero
    [void][E2E.Resize]::EnumWindows({ param($h, $l) $p = 0; [void][E2E.Resize]::GetWindowThreadProcessId($h, [ref]$p)
      $t = New-Object System.Text.StringBuilder 64; [void][E2E.Resize]::GetWindowText($h, $t, 64)
      if ($p -eq ${child.pid} -and [E2E.Resize]::IsWindowVisible($h) -and $t.ToString() -eq "CIPHER VAULT") { $script:w = $h; return $false }
      $true }, [System.IntPtr]::Zero)
    $s = [E2E.Resize]::GetDpiForWindow($script:w) / 96
    $o = New-Object E2E.Resize+RECT; $c = New-Object E2E.Resize+RECT
    [void][E2E.Resize]::GetWindowRect($script:w, [ref]$o); [void][E2E.Resize]::GetClientRect($script:w, [ref]$c)
    # The sizes are of the inside of the window, as windowState reads them; the frame is added on.
    $fw = ($o.Right - $o.Left) - $c.Right; $fh = ($o.Bottom - $o.Top) - $c.Bottom
    [void][E2E.Resize]::SetWindowPos($script:w, [System.IntPtr]::Zero, 0, 0, [int](${width} * $s) + $fw, [int](${height} * $s) + $fh, 0x0016)`);
  const summonAndWait = async (label) => {
    const mark = events.length;
    writeFileSync(summonFile, "");
    await until(label, () => events.slice(mark).some((event) => event === "summoned" || event === "summon-hidden"));
    return events.slice(mark).find((event) => event === "summoned" || event === "summon-hidden");
  };
  // Waits for the window's topmost style, and names the last state it read when it times out.
  // Windows may not apply it to a window in the background, which happens when another window takes the
  // focus during the check; that case is reported as unverified instead of failing.
  const untilTopmost = async (expected) => {
    let last;
    await until(`the window's topmost style ${expected}`, () => (last = windowState())[2] === expected, 10000).catch((error) => {
      if (expected === "True" && last?.[3] === "False") { (result.topmostUnverified ??= []).push(last); return; }
      throw new Error(`${error.message}; last state ${JSON.stringify(last)}`);
    });
  };
  const settingsFile = path.join(data, "app-settings.json");
  const usable = await status(page);
  result.autoLock = { minutes: usable.autoLockMinutes, idleTimeoutMs: usable.idleTimeoutMs, file: readFileSync(settingsFile, "utf8") };
  assert.deepEqual(result.autoLock, { minutes: 15, idleTimeoutMs: 900000, file: '{"autoLockMinutes":15}' }, "a new vault locks after 15 minutes");
  await menu(page, "ツール", "設定…");
  await until("the settings", () => page.evaluate(`document.querySelector(".settings-dialog[open] #settings-auto-lock")?.value === "15"`));
  // Turning it off asks first, and "no" leaves the time as it was; any other time is saved at once.
  await choose(page, "#settings-auto-lock", "off");
  await until("the question", () => page.evaluate(`!!document.querySelector(".confirm-dialog[open]")`));
  await click(page, "[data-confirm-cancel]");
  await until("the question gone", () => page.evaluate(`!document.querySelector(".confirm-dialog")`));
  assert.equal(await page.evaluate(`document.querySelector("#settings-auto-lock").value`), "15");
  assert.equal(readFileSync(settingsFile, "utf8"), '{"autoLockMinutes":15}');
  await choose(page, "#settings-auto-lock", "30");
  await until("the saved time", () => settingsSay(page, "30分操作がないとロックします"));
  assert.equal(readFileSync(settingsFile, "utf8"), '{"autoLockMinutes":30}');
  await choose(page, "#settings-auto-lock", "off");
  await until("the question again", () => page.evaluate(`!!document.querySelector(".confirm-dialog[open]")`));
  await click(page, "[data-confirm-accept]");
  await until("the warning", async () => await settingsSay(page, "自動ロックを無効にしました") && await page.evaluate(`!!document.querySelector(".settings-warning")`));
  await screenshot(page, screenshotDirectory, "tauri-shell-settings");
  await closeSettings(page);
  await until("the saved setting", async () => (await status(page)).idleTimeoutMs === null && !(await page.evaluate(`!!document.querySelector("dialog[open]")`)));
  assert.equal(readFileSync(settingsFile, "utf8"), '{"autoLockMinutes":null}');
  const settingSession = JSON.stringify((await status(page)).sessionId);
  result.autoLockRefused = await settle(page, `window.passwordManager.setAutoLock({ autoLockMinutes: 7 }, ${settingSession})`);
  assert.deepEqual(result.autoLockRefused, { error: "autoLockDurationInvalid" });
  assert.equal((await settle(page, `window.passwordManager.setAutoLock({ autoLockMinutes: 15 }, ${settingSession})`)).value.idleTimeoutMs, 900000);

  const usableSession = JSON.stringify((await status(page)).sessionId);
  const login = (name, url) => `window.passwordManager.createEntry(${JSON.stringify({ serviceName: name, loginId: `synthetic-${name}-id`, password: `synthetic-${name}-password`, url, notes: "synthetic note", tags: [] })}, ${usableSession})`;
  const withUrl = await page.evaluate(login("URLあり", "https://example.test/login"));
  const scriptUrl = await page.evaluate(login("スクリプト", "javascript:alert(1)"));
  const fileUrl = await page.evaluate(login("ファイル", "file:///C:/Windows/win.ini"));
  const credentialUrl = await page.evaluate(login("認証付き", "https://user:secret@example.test/"));
  result.urlRefusals = {};
  for (const [name, entry] of Object.entries({ script: scriptUrl, file: fileUrl, credentials: credentialUrl, none: carried })) {
    result.urlRefusals[name] = await settle(page, `window.passwordManager.openEntryUrl(${JSON.stringify(entry.id)}, ${usableSession})`);
  }
  const REFUSED_URL = "urlRefused";
  assert.deepEqual(result.urlRefusals, { script: { error: REFUSED_URL }, file: { error: REFUSED_URL }, credentials: { error: REFUSED_URL }, none: { error: "entryUrlMissing" } });
  assert.equal(events.some((event) => event.startsWith("url-opened ")), false, "a refused URL is never opened");
  for (const entry of [scriptUrl, fileUrl, credentialUrl]) await page.evaluate(`window.passwordManager.deleteEntry(${JSON.stringify(entry.id)}, ${usableSession})`);
  await menu(page, "項目", "一覧を更新");
  const urlRow = `button[data-entry-id="${withUrl.id}"]`;
  await until("the new row", () => page.evaluate(`!!document.querySelector(${JSON.stringify(urlRow)}) && document.querySelectorAll(".entry-row").length === 2`));
  await click(page, urlRow);
  await until("the selected entry", () => page.evaluate(`document.querySelector(".inspector-title")?.textContent === "URLあり"`));
  // A favorite is kept encrypted inside its entry; the first one keeps a copy of the vault for older releases.
  await click(page, ".inspector-header .favorites-toggle");
  await until("the favorite star", () => page.evaluate(`!!document.querySelector(${JSON.stringify(`${urlRow} .entry-favorite`)})`));
  const favoriteItem = (await page.evaluate(`window.passwordManager.fetchEntries(${usableSession})`)).items.find((item) => item.id === withUrl.id);
  result.favorite = { favorite: favoriteItem.favorite, updatedAt: favoriteItem.updatedAt === withUrl.updatedAt,
    compatibilityCopy: vaultFiles().some((file) => path.basename(file) === "before-v5.sqlite"),
    plainText: vaultFiles().some((file) => ["favorite", "URLあり"].some((text) => readFileSync(file).includes(Buffer.from(text)))) };
  assert.deepEqual(result.favorite, { favorite: true, updatedAt: true, compatibilityCopy: true, plainText: false });
  await click(page, ".list-meta .favorites-toggle");
  await until("the favorites only", () => page.evaluate(`document.querySelectorAll(".entry-row").length === 1`));
  await click(page, ".list-meta .favorites-toggle");
  await until("every entry", () => page.evaluate(`document.querySelectorAll(".entry-row").length === 2`));

  // The shortcuts act on the open entry, copy through the fake clipboard, and count as using it.
  let usableMark = events.length;
  await press(page, "KeyB", "b", 66, CTRL);
  await until("the login ID copy", () => screenHas(page, "URLありのログインIDをコピーしました"));
  await press(page, "KeyC", "C", 67, CTRL | SHIFT);
  await until("the password copy", () => screenHas(page, "URLありのパスワードをコピーしました"));
  await press(page, "KeyU", "u", 85, CTRL);
  await until("the opened URL", () => events.slice(usableMark).includes("url-opened https://example.test/login"));
  result.shortcuts = { reports: events.slice(usableMark).filter((event) => event.startsWith("clipboard-") || event.startsWith("url-opened ")) };
  assert.deepEqual(result.shortcuts.reports, ["clipboard-write", "clipboard-write", "url-opened https://example.test/login"]);
  await until("the use date", async () => !!(await page.evaluate(`window.passwordManager.fetchEntries(${usableSession})`)).items.find((item) => item.id === withUrl.id).lastUsedAt);
  // A shortcut inside an open form does nothing to the clipboard, and Ctrl+F still finds the search.
  await click(page, ".sidebar-add");
  await until("the new form", () => page.evaluate(`!!(${field("サービス")})`));
  usableMark = events.length;
  await press(page, "KeyB", "b", 66, CTRL);
  await until("the refusal notice", () => screenHas(page, "編集を終えてから使えます"));
  assert.equal(events.slice(usableMark).some((event) => event.startsWith("clipboard-")), false);
  assert.equal(await page.evaluate(`!!document.querySelector(".toast--info")`), true, "what was not done carries no check");
  // An empty form says what is missing under the field and goes there, without the browser's balloon.
  await click(page, ".editor-save-btn");
  result.fieldErrors = await page.evaluate(`({ count: document.querySelectorAll(".editor-field > .field-error").length, first: document.querySelector(".field-error")?.innerText.trim(),
    marked: document.querySelectorAll('.editor-field input[aria-invalid="true"]').length, focused: document.activeElement === ${field("サービス")} })`);
  assert.deepEqual(result.fieldErrors, { count: 3, first: "入力してください", marked: 3, focused: true });
  await fill(page, "サービス", "a");
  await until("the message gone", () => page.evaluate(`document.querySelectorAll(".field-error").length === 2`));
  await fill(page, "サービス", "");
  await page.evaluate(`[...document.querySelectorAll(".editor-actions button")].find((node) => node.textContent.trim() === "キャンセル").click()`);
  await press(page, "KeyF", "f", 70, CTRL);
  await until("the search focus", () => page.evaluate(`document.activeElement?.classList.contains("search-input")`));
  // The narrowest list still leaves room to type, and the number found is in the line under the filters.
  await page.evaluate(`document.querySelector(".pane-resizer").dispatchEvent(new KeyboardEvent("keydown", { key: "Home", bubbles: true, cancelable: true }))`);
  await type(page, ".sidebar-head .search-input", "画面");
  await until("the number found", () => page.evaluate(`document.querySelector(".list-count")?.textContent === "1 / 2件"`));
  await sleep(300);
  result.narrowSearch = await page.evaluate(`Math.round(document.querySelector(".sidebar-head .search-input").getBoundingClientRect().width)`);
  assert.ok(result.narrowSearch >= 60, `the search input is ${result.narrowSearch}px wide`);
  await click(page, '.sidebar-head .search-box button');
  await page.evaluate(`document.querySelector(".pane-resizer").dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }))`);
  // An error left from one action goes when the next one succeeds.
  await click(page, row);
  await until("the item without a URL", () => page.evaluate(`document.querySelector(".inspector-title")?.textContent === "画面で追加" && !!document.querySelector('.entry-view-field button[aria-label="パスワードをコピー"]')`));
  await press(page, "KeyU", "u", 85, CTRL);
  await until("the error", () => page.evaluate(`!!document.querySelector(".toast--error")`));
  await press(page, "KeyB", "b", 66, CTRL);
  await until("the copy in its place", async () => await screenHas(page, "画面で追加のログインIDをコピーしました") && !await page.evaluate(`!!document.querySelector(".toast--error")`));
  await click(page, urlRow);
  // Its title is there before the click, so the values below it are waited for too: they come back after a load.
  await until("the selected entry", () => page.evaluate(`document.querySelector(".inspector-title")?.textContent === "URLあり"
    && !!document.querySelector('.entry-view-field button[aria-label="パスワードをコピー"]')`));

  // Concealed, as on the way back from the tray: what is not drawn yet takes no keys, neither the
  // shortcuts nor a press of the button that had the focus.
  usableMark = events.length;
  await page.evaluate(`document.querySelector('.entry-view-field button[aria-label="パスワードをコピー"]').focus();
    document.documentElement.setAttribute("data-concealed", ""); window.dispatchEvent(new Event("cipher-vault-concealed"))`);
  await page.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", text: "\r", windowsVirtualKeyCode: 13 });
  await page.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 });
  await press(page, "KeyB", "b", 66, CTRL);
  await press(page, "KeyC", "C", 67, CTRL | SHIFT);
  await press(page, "KeyU", "u", 85, CTRL);
  await press(page, "KeyN", "n", 78, CTRL);
  await sleep(500);
  result.concealedKeys = { reports: events.slice(usableMark).filter((event) => event === "clipboard-write" || event.startsWith("url-opened ")),
    form: await page.evaluate(`!!document.querySelector(".entry-editor--editing")`) };
  assert.deepEqual(result.concealedKeys, { reports: [], form: false });
  await page.evaluate(`window.dispatchEvent(new Event("cipher-vault-shown"))`);
  await until("the page drawn again", () => page.evaluate(`!document.documentElement.hasAttribute("data-concealed")`));
  await press(page, "KeyB", "b", 66, CTRL);
  await until("the copy after the return", () => events.slice(usableMark).includes("clipboard-write"));
  // A copy made while concealed but reported late would be a second one.
  await sleep(500);
  assert.equal(events.slice(usableMark).filter((event) => event === "clipboard-write").length, 1);

  // Compact: a narrow column with the sign-in values only, no maximize, and the normal size back afterwards.
  await press(page, "KeyM", "M", 77, CTRL | SHIFT);
  await until("the compact view", () => page.evaluate(`document.querySelector(".compact-detail-title")?.textContent === "URLあり"`));
  await sleep(500);
  result.compact = { window: windowState().slice(0, 3), ...await page.evaluate(`({
    fields: [...document.querySelectorAll(".compact-view .entry-view-field dt")].map((node) => node.textContent),
    notes: document.body.innerText.includes("synthetic note"),
    maximize: !!document.querySelector('.window-control[aria-label="最大化"]'),
    listToggle: !!document.querySelector('.app-menu-bar button[aria-label="一覧をアイコンだけにする"]')
  })`) };
  assert.deepEqual(result.compact, { window: ["400", result.compact.window[1], "False"], fields: ["ログインID", "パスワード", "URL"], notes: false, maximize: false, listToggle: false });
  await screenshot(page, screenshotDirectory, "tauri-shell-compact");
  usableMark = events.length;
  await click(page, '.compact-view button[aria-label="URLをブラウザで開く"]');
  await until("the opened URL", () => events.slice(usableMark).includes("url-opened https://example.test/login"));
  // This notice comes after the opening, so a later one is not replaced by it.
  await until("the notice of the opened URL", () => screenHas(page, "ブラウザでURLを開きました"));
  await page.evaluate(`document.querySelector(".compact-detail button").focus()`);
  await page.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await page.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
  await until("the compact list", () => page.evaluate(`!!document.querySelector(".compact-list")`));
  await click(page, `.compact-list ${urlRow}`);
  await until("the entry opened again", () => page.evaluate(`document.querySelector(".compact-detail-title")?.textContent === "URLあり"`));
  // In the list, the shortcuts wait for an entry to be opened: the row in focus may not be the one opened
  // before. The key here comes in the same task as the return to the list, so no later task can be what
  // stops the shortcut from copying the entry that has just left the screen.
  usableMark = events.length;
  result.compactReturn = await page.evaluate(`(async () => {
    const key = (target, init) => target.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true, cancelable: true, ...init }));
    key(document.querySelector(".compact-detail button"), { key: "Escape", code: "Escape" });
    for (let turn = 0; turn < 20 && !document.querySelector(".compact-list"); turn++) await Promise.resolve();
    const list = !!document.querySelector(".compact-list");
    key(document.body, { key: "C", code: "KeyC", ctrlKey: true, shiftKey: true });
    const toast = () => document.querySelector(".compact-view .toast")?.textContent ?? null;
    for (let turn = 0; turn < 20 && toast() !== "項目を開いてから使えます"; turn++) await Promise.resolve();
    return { list, toast: toast() };
  })()`);
  assert.deepEqual(result.compactReturn, { list: true, toast: "項目を開いてから使えます" });
  // A copy would reach the desktop a little later. Only a write counts: an earlier copy may expire now.
  await sleep(500);
  result.compactList = await page.evaluate(`[...document.querySelectorAll(".compact-list [role=group]")].map((node) => node.getAttribute("aria-label") + ":" + node.querySelectorAll(".entry-row").length)`);
  assert.deepEqual(result.compactList, ["お気に入り:1", "最近使用:1"]);
  assert.equal(events.slice(usableMark).includes("clipboard-write"), false);
  await type(page, ".compact-head .search-input", "画面");
  await until("the search", () => page.evaluate(`document.querySelectorAll(".compact-list .entry-row").length === 1`));
  await type(page, ".compact-head .search-input", "見つからない名前");
  await until("the empty search explained", () => page.evaluate(`document.querySelector(".compact-list")?.innerText.trim().startsWith("一致する項目はありません")`));
  await click(page, ".compact-list .list-empty button");
  await until("the whole list again", () => page.evaluate(`document.querySelectorAll(".compact-list .entry-row").length === 2`));
  await click(page, ".compact-pin");
  await until("the topmost report", () => events.includes("always-on-top true"));
  await untilTopmost("True");
  await menu(page, "表示", "ルミナスデザイン");
  await sleep(400);
  await screenshot(page, screenshotDirectory, "tauri-shell-compact-luminous");
  await menu(page, "表示", "シンプルデザイン");
  await click(page, ".compact-pin");
  await until("the normal report", () => events.includes("always-on-top false"));
  await untilTopmost("False");
  await click(page, '.compact-head button[aria-label="通常表示に戻す"]');
  await until("the normal view", () => page.evaluate(`!document.querySelector(".compact-view") && !!document.querySelector(".vault-sidebar")`));
  await sleep(500);
  result.afterCompact = windowState().slice(0, 3);
  assert.deepEqual(result.afterCompact, [String(initialSize[0]), String(initialSize[1]), "False"], "the normal size comes back");
  await page.evaluate(`localStorage.removeItem("cipher-vault.list-favorites-only")`);

  // ---- The call-up shortcut: off until chosen, checked again by the desktop, and never revealing anything.
  const prefsFile = path.join(data, "window-prefs.json");
  result.hotkey = { initial: await page.evaluate("window.passwordManager.getGlobalShortcut()") };
  assert.deepEqual(result.hotkey.initial, { shortcut: null, summonCompact: true, registered: false, error: null }, "no system-wide key is taken until the user chooses one");
  const hotkeySession = JSON.stringify((await status(page)).sessionId);
  result.hotkey.refused = {};
  for (const [name, shortcut] of Object.entries({ oneModifier: "Ctrl+K", inApp: "Ctrl+Shift+C", spelling: "ctrl+alt+k" })) {
    result.hotkey.refused[name] = await settle(page, `window.passwordManager.setGlobalShortcut(${JSON.stringify({ shortcut, summonCompact: true })}, ${hotkeySession})`);
  }
  assert.deepEqual(result.hotkey.refused, {
    oneModifier: { error: "shortcutInvalid" },
    inApp: { error: "shortcutReserved" },
    spelling: { error: "shortcutInvalid" }
  });
  result.hotkey.staleSession = await settle(page, `window.passwordManager.setGlobalShortcut({ shortcut: "Ctrl+Alt+Shift+F11", summonCompact: true }, "00000000-0000-4000-8000-000000000000")`);
  assert.ok(result.hotkey.staleSession.error, "another session cannot change the key");
  // Through the settings: the key is recorded from a key press, which saves it.
  await menu(page, "ツール", "設定…");
  await settingsTab(page, "window");
  await until("the shortcut setting", () => page.evaluate(`document.querySelector(".settings-dialog[open] .shortcut-recorder")?.textContent === "なし"`));
  // A mouse click also focuses the button, which then reads the keys; element.click() alone does not.
  // Recording stops when the window loses the focus, so it is started again until it holds.
  await until("the recorder waiting for a key", () => page.evaluate(`(() => {
    const recorder = document.querySelector(".shortcut-recorder");
    if (document.activeElement === recorder && recorder.matches(".shortcut-recorder--recording")) return true;
    recorder.focus();
    if (!recorder.matches(".shortcut-recorder--recording")) recorder.click();
    return false;
  })()`));
  // Escape ends the recording and leaves the settings open.
  await press(page, "Escape", "Escape", 27, 0);
  await until("the recording ended", () => page.evaluate(`!!document.querySelector(".settings-dialog[open]") && document.querySelector(".shortcut-recorder").textContent === "なし"`));
  await click(page, ".shortcut-recorder");
  await until("the recorder waiting again", () => page.evaluate(`document.activeElement === document.querySelector(".shortcut-recorder--recording")`));
  await press(page, "KeyK", "K", 75, CTRL);
  await until("the refused key", () => screenHas(page, "Ctrl・Alt・Shiftのうち2つ以上"));
  await press(page, "F11", "F11", 122, CTRL | ALT | SHIFT);
  await until("the recorded key", () => page.evaluate(`document.querySelector(".shortcut-recorder").textContent === "Ctrl+Alt+Shift+F11"`));
  await until("the saved key", () => settingsSay(page, "Ctrl+Alt+Shift+F11で呼び出せます"));
  await screenshot(page, screenshotDirectory, "tauri-shell-settings-shortcut");
  // Changes made faster than they are saved all count, and none undoes another.
  await page.evaluate(`(() => { const press = (id) => document.querySelector(\`.settings-dialog input[aria-labelledby="settings-\${id}-label"]\`).click(); press("compact"); press("notice"); press("tray"); })()`);
  await until("the last of three quick changes", () => settingsSay(page, "ウィンドウを閉じるとアプリを終了します"));
  const quick = JSON.parse(readFileSync(prefsFile, "utf8"));
  assert.deepEqual([quick.summonCompact, quick.trayNotice, quick.closeToTray, quick.globalShortcut], [false, false, false, "Ctrl+Alt+Shift+F11"]);
  await click(page, TRAY_SWITCH);
  await until("the tray on again", () => settingsSay(page, "タスクトレイに格納します"));
  await page.evaluate(`(() => { const press = (id) => document.querySelector(\`.settings-dialog input[aria-labelledby="settings-\${id}-label"]\`).click(); press("compact"); press("notice"); })()`);
  await until("the notice on again", () => settingsSay(page, "格納したときに通知します"));
  await closeSettings(page);
  result.hotkey.saved = await page.evaluate("window.passwordManager.getGlobalShortcut()");
  result.hotkey.file = JSON.parse(readFileSync(prefsFile, "utf8"));
  // Another app may already hold the key on this machine; the setting then says so instead of failing silently.
  assert.equal(result.hotkey.saved.shortcut, "Ctrl+Alt+Shift+F11");
  assert.equal(result.hotkey.file.globalShortcut, "Ctrl+Alt+Shift+F11");
  if (!result.hotkey.saved.registered) assert.ok(result.hotkey.saved.error, "a refused key names the reason");
  // Pressed from another app while open: the window comes forward in the compact layout, at the search, with no entry open.
  await click(page, `button[data-entry-id="${carried.id}"]`);
  await until("the selected entry", () => page.evaluate(`document.querySelector(".inspector-title")?.textContent === "画面で追加"`));
  await page.evaluate("window.passwordManager.minimizeWindow()");
  await sleep(400);
  assert.equal(await summonAndWait("the summoned window"), "summoned");
  await until("the compact search", () => page.evaluate(`!!document.querySelector(".compact-list") && document.activeElement === document.querySelector(".compact-head .search-input")`));
  result.hotkey.summoned = await page.evaluate(`({ detail: !!document.querySelector(".compact-detail"), secrets: document.body.innerText.includes(${JSON.stringify(generated)}) })`);
  assert.deepEqual(result.hotkey.summoned, { detail: false, secrets: false });
  // The compact window keeps a height of the user's choosing, scrolls instead of breaking, and gets it back next time.
  resizeWindow(400, 420);
  await sleep(600);
  result.compactResized = { window: windowState().slice(0, 3), ...await page.evaluate(`({
    overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
    listScrolls: getComputedStyle(document.querySelector(".compact-list")).overflowY
  })`) };
  assert.equal(result.compactResized.window[1], "420", "the compact height follows the window edge");
  assert.equal(result.compactResized.overflow, false, "nothing sticks out sideways");
  resizeWindow(400, 460);
  await sleep(600);
  await click(page, '.compact-head button[aria-label="通常表示に戻す"]');
  await until("the normal view", () => page.evaluate(`!document.querySelector(".compact-view")`));
  await sleep(500);
  result.compactSaved = JSON.parse(readFileSync(prefsFile, "utf8")).compactBounds;
  assert.equal(Math.round(result.compactSaved.height), 460);
  await press(page, "KeyM", "M", 77, CTRL | SHIFT);
  await until("the compact view again", () => page.evaluate(`!!document.querySelector(".compact-view")`));
  await sleep(600);
  assert.equal(windowState()[1], "460", "the compact window comes back at the height it had");
  await press(page, "KeyM", "M", 77, CTRL | SHIFT);
  await until("the normal view", () => page.evaluate(`!document.querySelector(".compact-view")`));
  await sleep(500);
  assert.deepEqual(windowState().slice(0, 3), [String(initialSize[0]), String(initialSize[1]), "False"], "the normal size comes back again");
  // Pressed while locked: only the lock screen comes forward, waiting for the master password.
  await click(page, '.app-menu-bar button[aria-label="ロック"]');
  await until("the lock screen", () => page.evaluate(`!!document.querySelector('input[aria-label="マスターパスワード"]')`));
  await page.evaluate("window.passwordManager.minimizeWindow()");
  await sleep(400);
  assert.equal(await summonAndWait("the summoned lock screen"), "summoned");
  await until("the password field", () => page.evaluate(`document.activeElement === document.querySelector('input[aria-label="マスターパスワード"]')`));
  assert.equal(await page.evaluate(`!!document.querySelector(".compact-view") || !!document.querySelector(".vault-sidebar")`), false, "nothing of the vault is shown while locked");
  await submitPassword(page, NEW_PASSWORD, false);
  await until("unlocked again", async () => (await status(page)).isUnlocked);
  await page.evaluate(`window.passwordManager.setGlobalShortcut({ shortcut: null, summonCompact: true }, ${JSON.stringify((await status(page)).sessionId)})`);
  assert.equal(JSON.parse(readFileSync(prefsFile, "utf8")).globalShortcut, null);

  // ---- Questions are the app's own dialogs: window.confirm is never called, the safe answer has the
  // focus, Escape and "編集に戻る" keep everything, and a lock answers an open question with "no".
  await page.evaluate(`window.nativeConfirms = 0; window.confirm = () => { window.nativeConfirms++; return true; }`);
  const asked = (title) => until(`the question "${title}"`, () => page.evaluate(`document.querySelector(".confirm-dialog[open] h2")?.textContent === ${JSON.stringify(title)}`));
  const answered = () => until("the question closed", () => page.evaluate(`!document.querySelector(".confirm-dialog")`));
  const doomed = await page.evaluate(`window.passwordManager.createEntry({ serviceName: "削除の確認", loginId: "synthetic-delete-id", password: "synthetic-delete-password" }, ${JSON.stringify((await status(page)).sessionId)})`);
  await menu(page, "項目", "一覧を更新");
  await until("the new row", () => page.evaluate(`!!document.querySelector('button[data-entry-id="${doomed.id}"]')`));
  await click(page, `button[data-entry-id="${doomed.id}"]`);
  await until("the entry to delete", () => page.evaluate(`document.querySelector(".inspector-title")?.textContent === "削除の確認"`));
  // The detail closes with Escape or its arrow, showing nothing of the item, and the list keeps its row in focus.
  const detailClosed = () => page.evaluate(`!document.querySelector(".inspector-title") && !!document.querySelector(".inspector-empty") && document.activeElement?.dataset.entryId === ${JSON.stringify(doomed.id)}`);
  await page.evaluate(`document.querySelector('button[data-entry-id="${doomed.id}"]').focus()`);
  await press(page, "Escape", "Escape", 27, 0);
  await until("the detail closed by Escape", detailClosed);
  await click(page, `button[data-entry-id="${doomed.id}"]`);
  await until("the entry opened again", () => page.evaluate(`document.querySelector(".inspector-title")?.textContent === "削除の確認"`));
  await click(page, '.inspector-header button[aria-label="詳細を閉じる"]');
  await until("the detail closed by its button", detailClosed);
  await click(page, `button[data-entry-id="${doomed.id}"]`);
  await until("the entry to delete again", () => page.evaluate(`document.querySelector(".inspector-title")?.textContent === "削除の確認"`));
  const inspectorButton = (label) => `document.querySelector(${JSON.stringify(`.inspector-actions button[aria-label="${label}"]`)}).click()`;
  await page.evaluate(inspectorButton("削除"));
  await asked("項目を削除しますか？");
  result.question = await page.evaluate(`({
    message: document.querySelector(".confirm-dialog[open] .confirm-dialog-message").textContent,
    focused: document.activeElement?.textContent,
    behindIsInert: !!document.querySelector(".vault-sidebar").closest("[inert]")
  })`);
  await screenshot(page, screenshotDirectory, "tauri-shell-confirm-delete");
  await press(page, "Escape", "Escape", 27, 0);
  await answered();
  assert.ok(await page.evaluate(`!!document.querySelector('button[data-entry-id="${doomed.id}"]')`), "Escape keeps the entry");
  await page.evaluate(inspectorButton("削除"));
  await asked("項目を削除しますか？");
  await click(page, ".confirm-dialog[open] [data-confirm-accept]");
  await until("the deleted row", () => page.evaluate(`!document.querySelector('button[data-entry-id="${doomed.id}"]')`));
  assert.deepEqual(result.question, { message: "「削除の確認」を削除します。元に戻せません。", focused: "キャンセル", behindIsInert: true });
  await click(page, `button[data-entry-id="${carried.id}"]`);
  await until("the entry to edit", () => page.evaluate(`document.querySelector(".inspector-title")?.textContent === "画面で追加"`));
  await page.evaluate(inspectorButton("編集"));
  await fill(page, "サービス", "画面で追加（変更）");
  await click(page, '.app-menu-bar button[aria-label="ロック"]');
  await asked("保存していない変更があります");
  await click(page, ".confirm-dialog[open] [data-confirm-cancel]");
  await answered();
  result.backToEditing = { unlocked: (await status(page)).isUnlocked, typed: await page.evaluate(`${field("サービス")}?.value`) };
  assert.deepEqual(result.backToEditing, { unlocked: true, typed: "画面で追加（変更）" });
  await click(page, '.app-menu-bar button[aria-label="ロック"]');
  await asked("保存していない変更があります");
  await page.evaluate(`window.passwordManager.lockVault(${JSON.stringify((await status(page)).sessionId)})`);
  await until("the lock screen", () => lockScreenShown(page));
  await answered();
  assert.equal(await page.evaluate("window.nativeConfirms"), 0, "window.confirm is never used");
  await submitPassword(page, NEW_PASSWORD, false);
  await until("unlocked again", async () => (await status(page)).isUnlocked);
  await until("the list again", () => page.evaluate(`!!document.querySelector('button[data-entry-id="${carried.id}"]')`));

  const reportsSince = (mark) => events.slice(mark).filter((event) => event.startsWith("vault-locked ") || event.startsWith("clipboard-"));
  const copy = async () => settle(page, `window.passwordManager.copyText("synthetic-clipboard-value", ${JSON.stringify((await status(page)).sessionId)})`);
  let mark = events.length;
  await click(page, `button[data-entry-id="${carried.id}"]`);
  await until("the selected entry", () => page.evaluate(`document.querySelector(".inspector-title")?.textContent === "画面で追加"`));
  await menu(page, "項目", "パスワードをコピー");
  await until("the copy notice", () => screenHas(page, "パスワードをコピーしました"));
  assert.deepEqual(reportsSince(mark), ["clipboard-write"]);
  mark = events.length;
  await click(page, '.app-menu-bar button[aria-label="ロック"]');
  await until("the cleared copy", () => events.slice(mark).includes("clipboard-clear"));
  result.copyThroughScreen = { lockReports: reportsSince(mark).sort() };
  assert.deepEqual(result.copyThroughScreen.lockReports, ["clipboard-clear", "vault-locked manual"]);

  result.osEvents = {};
  for (const scenario of OS_SCENARIOS) {
    await submitPassword(page, NEW_PASSWORD, false);
    await until("the unlocked list", async () => (await status(page)).isUnlocked);
    assert.deepEqual(await copy(), { value: null });
    mark = events.length;
    sendOsMessage(osWindow, scenario.away);
    await until("the cleared copy", () => events.slice(mark).includes("clipboard-clear"));
    const away = await status(page);
    // While away, unlocking is refused even with the right password.
    const refused = await settle(page, `window.passwordManager.unlockVault({ masterPassword: ${JSON.stringify(NEW_PASSWORD)} }, ${JSON.stringify(away.sessionId)})`);
    sendOsMessage(osWindow, scenario.back);
    const back = await status(page);
    result.osEvents[scenario.name] = { reports: reportsSince(mark), awayReason: away.lockReason, refused: refused.error, backReason: back.lockReason };
    assert.deepEqual(result.osEvents[scenario.name], { reports: [`vault-locked ${scenario.awayReason}`, "clipboard-clear", `vault-locked ${scenario.backReason}`], awayReason: scenario.awayReason, refused: AWAY_ERROR, backReason: scenario.backReason });
    assert.equal(back.isUnlocked, false, "returning never unlocks by itself");
  }

  // A copy clears itself after 30 seconds while the vault stays open.
  await submitPassword(page, NEW_PASSWORD, false);
  await until("the unlocked list", async () => (await status(page)).isUnlocked);
  assert.deepEqual(await copy(), { value: null });
  mark = events.length;
  const copiedAt = Date.now();
  await until("the copy to expire", () => events.slice(mark).includes("clipboard-clear"), CLIPBOARD_CLEAR_AFTER_MS + 5000);
  result.copyExpiry = { afterSeconds: Math.round((Date.now() - copiedAt) / 1000), stillUnlocked: (await status(page)).isUnlocked };
  assert.ok(result.copyExpiry.afterSeconds >= 29, "not before the deadline");
  assert.equal(result.copyExpiry.stillUnlocked, true);
  result.copyRefusedForOtherSession = await settle(page, `window.passwordManager.copyText("x", "another-session")`);
  assert.ok(result.copyRefusedForOtherSession.error);

  // ---- The tray. The close button hides the window there: the vault keeps its state, the page stops
  // being drawn and hides what it showed, and the tray brings it back, locks it or opens the settings.
  const trayWindow = events.find((event) => event.startsWith("tray-window ")).split(" ")[1];
  const trayEvents = (since) => events.slice(since).filter((event) => /^(window-(hidden|shown)|tray-(notice|command|state)|vault-locked)/.test(event));
  const concealed = () => page.evaluate(`document.documentElement.hasAttribute("data-concealed")`);
  const inTray = async () => !windowShown(child.pid) && await concealed() && await page.evaluate(`document.visibilityState === "hidden"`);
  const backFromTray = async () => windowShown(child.pid) && !(await concealed()) && await page.evaluate(`document.visibilityState === "visible"`);
  const toTray = async (label) => {
    await click(page, ".window-control--close");
    await until(label, inTray);
  };
  result.tray = { settings: await page.evaluate("window.passwordManager.getDesktopSettings()") };
  assert.deepEqual(result.tray.settings, { closeToTray: true, trayNotice: true, dragPassword: false, autostart: { available: true, enabled: false, blocked: false } }, "the tray is on by default, the start at sign-in off");
  await click(page, `button[data-entry-id="${carried.id}"]`);
  await until("the selected entry", () => page.evaluate(`document.querySelector(".inspector-title")?.textContent === "画面で追加"`));
  assert.equal(await page.evaluate(`document.querySelector(".window-control--close").getAttribute("aria-label")`), "タスクトレイに格納");
  mark = events.length;
  await toTray("the window in the tray");
  result.tray.hidden = { events: trayEvents(mark), unlocked: (await status(page)).isUnlocked, running: child.exitCode === null };
  assert.deepEqual(result.tray.hidden, { events: ["window-hidden", "tray-notice"], unlocked: true, running: true });
  // The double click brings it back as it was: still open, at the same entry, without a password.
  mark = events.length;
  sendOsMessage(trayWindow, TRAY_DOUBLE_CLICK);
  await until("the window back from the tray", backFromTray);
  result.tray.shown = { events: trayEvents(mark), unlocked: (await status(page)).isUnlocked, entry: await page.evaluate(`document.querySelector(".inspector-title")?.textContent`) };
  assert.deepEqual(result.tray.shown, { events: ["tray-command open", "window-shown"], unlocked: true, entry: "画面で追加" });
  // Hidden again: the notice was the first time only. The tray's lock acts on the hidden window, whose
  // page drops the entry for the lock screen at once, still without being drawn.
  mark = events.length;
  await toTray("the window in the tray again");
  writeFileSync(trayFile, "lock");
  await until("the lock from the tray", () => events.slice(mark).includes("tray-state locked"));
  await until("the lock screen behind the tray", async () => await lockScreenShown(page) && !(await page.evaluate(`document.body.textContent.includes("画面で追加")`)));
  result.tray.lockedHidden = { events: trayEvents(mark), unlocked: (await status(page)).isUnlocked, inTray: await inTray() };
  assert.deepEqual(result.tray.lockedHidden, { events: ["window-hidden", "tray-command lock", "vault-locked manual", "tray-state locked"], unlocked: false, inTray: true });
  // "設定" while locked shows the lock screen only.
  mark = events.length;
  writeFileSync(trayFile, "settings");
  await until("the window back for the settings", backFromTray);
  await sleep(600);
  result.tray.lockedSettings = await page.evaluate(`({ dialog: !!document.querySelector("dialog[open]"), lockScreen: !!document.querySelector('input[aria-label="マスターパスワード"]') })`);
  assert.deepEqual(result.tray.lockedSettings, { dialog: false, lockScreen: true });
  // A second launch brings the hidden window back; a start at sign-in leaves it in the tray.
  await toTray("the locked window in the tray");
  const signInAgain = spawnSync(exe, ["--autostart"], { env: { ...process.env, CIPHER_VAULT_DATA_DIR: data }, encoding: "utf8", timeout: 20000 });
  await sleep(800);
  result.tray.signInAgain = { exitCode: signInAgain.status, reported: signInAgain.stdout.includes("e2e-event already-running"), inTray: await inTray() };
  assert.deepEqual(result.tray.signInAgain, { exitCode: 0, reported: true, inTray: true });
  mark = events.length;
  const launchAgain = spawnSync(exe, [], { env: { ...process.env, CIPHER_VAULT_DATA_DIR: data }, encoding: "utf8", timeout: 20000 });
  await until("the window back from a second launch", backFromTray);
  result.tray.launchAgain = { exitCode: launchAgain.status, reported: launchAgain.stdout.includes("e2e-event already-running"), events: trayEvents(mark) };
  assert.deepEqual(result.tray.launchAgain, { exitCode: 0, reported: true, events: ["tray-command open", "window-shown"] });
  // "設定" while open shows the window with the settings, which hold the tray's three settings.
  await submitPassword(page, NEW_PASSWORD, false);
  await until("unlocked again", async () => (await status(page)).isUnlocked);
  await toTray("the open window in the tray");
  writeFileSync(trayFile, "settings");
  await until("the settings from the tray", async () => await backFromTray() && await page.evaluate(`!!document.querySelector(".settings-dialog[open]")`));
  await settingsTab(page, "window");
  // The settings are switches named by their item's label.
  const trayChecks = `["settings-tray-label", "settings-notice-label", "settings-autostart-label"].map((label) => document.querySelector(\`.settings-dialog input[aria-labelledby="\${label}"]\`)).map((node) => [node.getAttribute("role"), document.getElementById(node.getAttribute("aria-labelledby")).textContent.trim(), node.checked, node.disabled])`;
  await until("the tray settings read", () => page.evaluate(`!document.querySelector(${JSON.stringify(TRAY_SWITCH)}).disabled`));
  result.tray.settingsDialog = await page.evaluate(trayChecks);
  assert.deepEqual(result.tray.settingsDialog, [
    ["switch", "ウィンドウを閉じるときはタスクトレイに格納する", true, false],
    ["switch", "格納したことを通知する", true, false],
    ["switch", "Windowsへのサインイン時に起動する", false, false]
  ]);
  await screenshot(page, screenshotDirectory, "tauri-shell-settings-tray");
  // The start at sign-in, turned on through the screen. The e2e build writes the entry it would add to
  // the registry into the test folder instead.
  await click(page, '.settings-dialog input[aria-labelledby="settings-autostart-label"]');
  await until("the saved start at sign-in", () => settingsSay(page, "サインイン時に起動します"));
  await closeSettings(page);
  const autostartFile = path.join(data, "autostart-e2e.txt");
  result.tray.autostart = { entry: readFileSync(autostartFile, "utf8"), state: (await page.evaluate("window.passwordManager.getDesktopSettings()")).autostart };
  assert.deepEqual(result.tray.autostart, { entry: `"${path.resolve(exe)}" --autostart`, state: { available: true, enabled: true, blocked: false } });
  const traySession = JSON.stringify((await status(page)).sessionId);
  result.tray.refused = {
    otherSession: await settle(page, `window.passwordManager.setDesktopSettings({ closeToTray: true, trayNotice: true, autostart: false }, "another-session")`),
    invalid: await settle(page, `window.passwordManager.setDesktopSettings({ closeToTray: "yes", trayNotice: true, autostart: false }, ${traySession})`)
  };
  assert.ok(result.tray.refused.otherSession.error, "another session cannot change them");
  assert.deepEqual(result.tray.refused.invalid, { error: "desktopSettingsInvalid" });
  assert.equal((await page.evaluate(`window.passwordManager.setDesktopSettings({ closeToTray: true, trayNotice: true, autostart: false }, ${traySession})`)).autostart.enabled, false);
  assert.throws(() => statSync(autostartFile), "turning it off removes the entry");
  // The idle limit counts on while the window is in the tray, and bringing it back is not activity:
  // with one minute, a window hidden for 35 seconds and then shown still locks a minute after the last use.
  await page.evaluate(`window.passwordManager.setAutoLock({ autoLockMinutes: 1 }, ${traySession})`);
  const lastUse = Date.now();
  mark = events.length;
  await toTray("the window in the tray for the idle limit");
  await sleep(35000);
  sendOsMessage(trayWindow, TRAY_DOUBLE_CLICK);
  await until("the window back before the limit", backFromTray);
  const shownUnlocked = (await status(page)).isUnlocked;
  // The expiry is found by the watchdog, which reports it through the tray's state.
  await until("the idle lock", () => events.slice(mark).includes("tray-state locked"), 45000);
  result.tray.idle = { shownUnlocked, lockedAfterSeconds: Math.round((Date.now() - lastUse) / 1000), reason: (await status(page)).lockReason };
  assert.equal(result.tray.idle.shownUnlocked, true);
  assert.equal(result.tray.idle.reason, "idle");
  assert.ok(result.tray.idle.lockedAfterSeconds >= 58 && result.tray.idle.lockedAfterSeconds <= 66, `locked ${result.tray.idle.lockedAfterSeconds} seconds after the last use`);
  await until("the lock screen after the idle limit", () => lockScreenShown(page));
  await submitPassword(page, NEW_PASSWORD, false);
  await until("unlocked again", async () => (await status(page)).isUnlocked);
  await page.evaluate(`window.passwordManager.setAutoLock({ autoLockMinutes: 15 }, ${JSON.stringify((await status(page)).sessionId)})`);
  await until("the list again", () => page.evaluate(`!!document.querySelector('button[data-entry-id="${carried.id}"]')`));

  // A second launch on the same folder exits before it opens the vault.
  const second = spawnSync(exe, [], { env: { ...process.env, CIPHER_VAULT_DATA_DIR: data }, encoding: "utf8", timeout: 20000 });
  result.secondLaunch = { exitCode: second.status, reported: second.stdout.includes("e2e-event already-running") };
  assert.deepEqual(result.secondLaunch, { exitCode: 0, reported: true });

  // ---- Updates. Only the setup updates itself, so this build points to the releases page.
  const unsupported = { status: "unsupported", currentVersion: VERSION };
  result.updates = { support: events.find((event) => event.startsWith("update-support ")), state: await settle(page, "window.passwordManager.getUpdateState()") };
  assert.deepEqual(result.updates, { support: "update-support false", state: { value: unsupported } });
  await click(page, '.app-menu-bar button[aria-label="バージョンと更新"]');
  await until("the version dialog", () => screenHas(page, "このバージョンはアプリ内で更新できません"));
  assert.equal(await page.evaluate(`[...document.querySelectorAll(".app-info-actions button")].map((node) => node.textContent).join()`), "ダウンロードページを開く");
  await page.evaluate(`[...document.querySelectorAll(".app-info-actions button")].find((node) => node.textContent === "ダウンロードページを開く").click()`);
  await until("the releases page", () => events.includes(`release-page ${RELEASE_PAGE}`));
  await page.evaluate(`document.querySelector(".app-info-dialog").close()`);
  result.updates.check = await settle(page, "window.passwordManager.checkForUpdates()");
  result.updates.download = await settle(page, "window.passwordManager.downloadUpdate()");
  result.updates.install = await settle(page, "window.passwordManager.installUpdate(false)");
  result.updates.invalidInstall = await settle(page, `window.passwordManager.installUpdate("yes")`);
  result.updates.after = await settle(page, "window.passwordManager.getUpdateState()");
  assert.deepEqual(result.updates, { ...result.updates, check: { value: null }, download: { value: null }, install: { value: null }, invalidInstall: { error: "invalidUpdateRequest" }, after: { value: unsupported } });
  // The plugin registers its own commands for the screen, but no capability grants them.
  for (const command of ["check", "download", "install", "download_and_install"]) {
    const refused = await settle(page, `window.__TAURI_INTERNALS__.invoke("plugin:updater|${command}", {})`);
    assert.match(refused.error ?? "", new RegExp(`^updater\\.${command} not allowed\\. Permissions`), `plugin:updater|${command} must be refused for lack of permission`);
  }
  assert.ok(!events.includes("update-dialog"), "no update step ran");

  // ---- The shell
  await until("the IPC response", () => page.responses.some((response) => response.url.startsWith("http://ipc.localhost/vault_status")));
  result.ipcCommands = [...new Set(page.responses.filter((response) => response.url.startsWith("http://ipc.localhost/")).map(({ url, status }) => `${status} ${new URL(url).pathname}`))];
  result.apiFrozen = await page.evaluate(`Object.isFrozen(window.passwordManager) && !Object.getOwnPropertyDescriptor(window, "passwordManager").writable`);
  assert.equal(result.apiFrozen, true);

  result.outsideFetch = await settle(page, `fetch("https://example.test/")`);
  assert.ok(result.outsideFetch.error, "an outside connection must fail");
  result.ungrantedCommand = await settle(page, `window.__TAURI_INTERNALS__.invoke("plugin:window|set_title", { label: "main", value: "changed" })`);
  assert.ok(result.ungrantedCommand.error, "a command no capability grants must be refused");
  // The window has no native frame: the screen's title bar maximizes and restores it through the
  // window operations its capability grants, while every other window command stays refused.
  assert.deepEqual(await page.evaluate(`[...document.querySelectorAll(".window-control")].map((node) => node.getAttribute("aria-label"))`), ["最小化", "最大化", "タスクトレイに格納"]);
  await page.evaluate("window.passwordManager.toggleMaximizeWindow()");
  await until("the maximized window", () => page.evaluate("window.passwordManager.isWindowMaximized()"));
  await until("the restore button", () => page.evaluate(`!!document.querySelector('.window-control[aria-label="元に戻す"]')`));
  await page.evaluate("window.passwordManager.toggleMaximizeWindow()");
  await until("the restored window", async () => !(await page.evaluate("window.passwordManager.isWindowMaximized()")));
  result.windowControls = true;
  result.unknownCommand = await settle(page, `window.__TAURI_INTERNALS__.invoke("update_apply", {})`);
  assert.ok(result.unknownCommand.error);
  result.newWindow = await page.evaluate(`window.open("https://example.test/") === null`);

  await page.evaluate(`location.href = "https://example.test/"`);
  await sleep(1500);
  result.locationAfterNavigation = await page.evaluate("location.origin");
  assert.equal(result.locationAfterNavigation, "http://tauri.localhost");

  result.windowTitle = powershell(`(Get-Process -Id ${child.pid}).MainWindowTitle`);
  assert.equal(result.windowTitle, "CIPHER VAULT");
  // Only this run's app counts: an installed CIPHER VAULT may be open alongside the test.
  result.windowCount = Number(powershell(`@(Get-Process -Name cipher-vault -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 -and $_.Path -eq '${path.resolve(exe).replaceAll("'", "''")}' }).Count`));
  assert.equal(result.windowCount, 1, "window.open must not have opened a window");
  result.webviewSettings = events.find((event) => event.startsWith("webview-settings "));
  assert.equal(result.webviewSettings, "webview-settings autofill=false autosave=false accelerators=false");

  const messages = [...new Set(page.messages)];
  result.ipcFallback = messages.some((message) => message.includes("IPC custom protocol failed"));
  assert.equal(result.ipcFallback, false, "IPC must not fall back to postMessage");
  // The refusal of an outside connection quotes the directive, which names ipc.localhost too.
  result.ipcBlockedByPolicy = messages.some((message) => /(Connecting to|cannot load) '?http:\/\/ipc\.localhost/.test(message));
  assert.equal(result.ipcBlockedByPolicy, false);
  result.outsideBlockedByPolicy = messages.some((message) => message.includes("https://example.test/") && message.includes("connect-src"));
  assert.equal(result.outsideBlockedByPolicy, true);
  result.console = messages.filter((message) => !message.startsWith("verbose:"));

  // ---- The display language: changed from the menu at once, without a session, and kept for the next start.
  const language = () => page.evaluate("window.passwordManager.getLanguage()");
  const shown = () => page.evaluate(`[document.documentElement.lang, document.querySelectorAll(".app-menu-trigger")[1].getAttribute("aria-label")]`);
  result.language = { initial: await language(), refused: await settle(page, `window.passwordManager.setLanguage("fr")`) };
  assert.deepEqual([result.language.initial.setting, result.language.initial.language], ["ja", "ja"]);
  assert.deepEqual(result.language.refused, { error: "languageInvalid" });
  assert.deepEqual(await shown(), ["ja", "項目"]);
  await menu(page, "表示", "English");
  await until("the screen in English", async () => (await shown()).join() === "en,Items");
  assert.ok(events.includes("language en"), "the tray follows");
  assert.equal(JSON.parse(readFileSync(prefsFile, "utf8")).language, "en");
  const japanese = /[\u3040-\u30ff\u4e00-\u9fff]/;
  result.language.englishErrors = await page.evaluate(`(async () => {
    document.querySelector(".sidebar-add").click();
    await new Promise((resolve) => setTimeout(resolve, 300));
    const input = document.querySelector(".editor-field input");
    input.form.reportValidity();
    await new Promise((resolve) => setTimeout(resolve, 100));
    const message = document.querySelector(".field-error")?.innerText.trim() ?? "";
    document.querySelector(".editor-actions button:not(.editor-save-btn)").click();
    return message;
  })()`);
  assert.equal(result.language.englishErrors, "Fill in this field", "the form's own checks are translated too");
  await until("the form closed", () => page.evaluate(`!document.querySelector(".editor-save-btn")`));
  await menu(page, "Tools", "Settings…");
  await until("the settings in English", () => screenHas(page, "Allow dragging passwords into fields"));
  result.language.settings = "";
  for (const name of ["security", "display", "window"]) {
    await settingsTab(page, name);
    await until(`the ${name} settings`, () => page.evaluate(`document.querySelector("#settings-panel").getAttribute("aria-labelledby") === "settings-tab-${name}"`));
    result.language.settings += await page.evaluate(`document.querySelector(".settings-dialog").innerText`);
  }
  // The languages are named in their own words, and nothing else is left in Japanese.
  assert.equal(japanese.test(result.language.settings.replaceAll("日本語", "")), false, result.language.settings);
  await sleep(500);
  await screenshot(page, screenshotDirectory, "tauri-shell-settings-english");
  await closeSettings(page, "Close");
  await sleep(500);
  await screenshot(page, screenshotDirectory, "tauri-shell-english");
  // On the lock screen too, where there is no session.
  await page.evaluate(`window.passwordManager.lockVault(${JSON.stringify((await status(page)).sessionId)})`);
  await until("the lock screen in English", () => page.evaluate(`!!document.querySelector('input[aria-label="Master password"]')`));
  await screenshot(page, screenshotDirectory, "tauri-shell-lock-english");
  result.language.lockScreen = await page.evaluate(`document.body.innerText`);
  assert.equal(japanese.test(result.language.lockScreen), false, result.language.lockScreen);
  await menu(page, "View", "日本語");
  await until("the lock screen in Japanese", () => lockScreenShown(page));
  await submitPassword(page, NEW_PASSWORD, false);
  await until("unlocked again", async () => (await status(page)).isUnlocked && !(await lockScreenShown(page)));

  // ---- Dragging a login's ID, and its password once the setting is on; nothing of other kinds, and never after a lock.
  const DRAG_SWITCH = '.settings-dialog input[aria-labelledby="settings-drag-label"]';
  const handles = () => page.evaluate(`document.querySelectorAll(".entry-view-field .drag-source").length`);
  const dragSession = (await status(page)).sessionId;
  const draggable = await page.evaluate(`window.passwordManager.createEntry({ serviceName: "ドラッグの確認", loginId: "synthetic-drag-id", password: "synthetic-drag-password" }, ${JSON.stringify(dragSession)})`);
  const apiKey = await page.evaluate(`window.passwordManager.createEntry({ type: "apiKey", serviceName: "ドラッグできないキー", apiKey: { key: "synthetic-drag-key" } }, ${JSON.stringify(dragSession)})`);
  const drag = (id, session = dragSession) => settle(page, `window.passwordManager.dragEntryPassword(${JSON.stringify(id)}, ${JSON.stringify(session)})`);
  const dragId = (id, session = dragSession) => settle(page, `window.passwordManager.dragEntryLoginId(${JSON.stringify(id)}, ${JSON.stringify(session)})`);
  const desktopSettings = () => page.evaluate("window.passwordManager.getDesktopSettings()");
  await menu(page, "項目", "一覧を更新");
  await until("the entry to drag", () => screenHas(page, "ドラッグの確認"));
  await click(page, `button[data-entry-id="${draggable.id}"]`);
  await until("the opened entry", () => page.evaluate(`document.querySelector(".inspector-title")?.textContent === "ドラッグの確認"`));
  result.drag = { initial: (await desktopSettings()).dragPassword, handles: await handles(), off: await drag(draggable.id), loginId: await dragId(draggable.id), apiKeyId: await dragId(apiKey.id),
    otherSession: await settle(page, `window.passwordManager.setPasswordDrag(true, "00000000-0000-4000-8000-000000000000")`),
    invalid: await settle(page, `window.passwordManager.setPasswordDrag("yes", ${JSON.stringify(dragSession)})`) };
  assert.deepEqual(result.drag, { initial: false, handles: 1, off: { error: "dragDisabled" }, loginId: { value: false }, apiKeyId: { error: "notDraggable" }, otherSession: { error: "changed" }, invalid: { error: "desktopSettingsInvalid" } },
    "off by default: only the login ID is dragged, and the desktop refuses the password as well");
  await menu(page, "ツール", "設定…");
  await until("the drag setting", () => page.evaluate(`!!document.querySelector(".settings-dialog[open]") && document.querySelector(${JSON.stringify(DRAG_SWITCH)})?.disabled === false`));
  assert.equal(await page.evaluate(`document.querySelector(${JSON.stringify(DRAG_SWITCH)}).checked`), false);
  await click(page, DRAG_SWITCH);
  // It asks first: until the answer nothing is allowed.
  await until("the question", () => page.evaluate(`!!document.querySelector(".confirm-dialog[open]")`));
  assert.equal((await desktopSettings()).dragPassword, false);
  await click(page, "[data-confirm-accept]");
  await until("the warning", () => page.evaluate(`!!document.querySelector(".settings-dialog[open] .settings-warning")`));
  await sleep(500);
  await screenshot(page, screenshotDirectory, "tauri-shell-settings-drag");
  await closeSettings(page);
  await until("the password's handle", async () => !(await page.evaluate(`!!document.querySelector("dialog[open]")`)) && await handles() === 2);
  assert.equal(JSON.parse(readFileSync(prefsFile, "utf8")).dragPassword, true);
  mark = events.length;
  // No mouse button is held here, so the drag ends before it could drop anything.
  result.dragOn = { noButton: await drag(draggable.id), events: events.slice(mark).filter((event) => event.startsWith("password-drag")), apiKey: await drag(apiKey.id), unknown: await drag("00000000-0000-4000-8000-000000000000") };
  assert.deepEqual(result.dragOn, { noButton: { value: false }, events: ["password-drag-started", "password-drag-ended false"], apiKey: { error: "notDraggable" }, unknown: { error: "entryNotFound" } });
  assert.equal(await page.evaluate(`document.body.innerText.includes("synthetic-drag-password")`), false, "the password stays masked");
  // A value is dragged only after it was held still: a drag that starts at once, or after the pointer
  // moved, is called off. Pointer and drag events stand in for the mouse, which a person holds.
  const LOGIN_ID = ".entry-view-field:not(:has(.secret-value)) .drag-source", PASSWORD_VALUE = ".entry-view-field:has(.secret-value) .drag-source";
  const holdThenDrag = (selector, { wait, move = false, release = false }) => page.evaluate(`(async () => {
    const node = document.querySelector(${JSON.stringify(selector)});
    const box = node.getBoundingClientRect();
    const at = (dx) => ({ bubbles: true, cancelable: true, button: 0, buttons: 1, pointerType: "mouse", isPrimary: true, clientX: box.left + 4 + dx, clientY: box.top + 4 });
    node.dispatchEvent(new PointerEvent("pointerdown", at(0)));
    await new Promise((resolve) => requestAnimationFrame(resolve));
    const pressing = node.classList.contains("drag-source--pressing");
    if (${move}) window.dispatchEvent(new PointerEvent("pointermove", at(12)));
    if (${release}) window.dispatchEvent(new PointerEvent("pointerup", { ...at(0), buttons: 0 }));
    await new Promise((resolve) => setTimeout(resolve, ${wait}));
    const lifted = node.classList.contains("drag-source--lifted");
    const event = new DragEvent("dragstart", { bubbles: true, cancelable: true, dataTransfer: new DataTransfer() });
    node.dispatchEvent(event);
    const carried = event.dataTransfer.getData("text/plain");
    node.dispatchEvent(new DragEvent("dragend", { bubbles: true }));
    window.dispatchEvent(new PointerEvent("pointerup", at(0)));
    return { pressing, lifted, refused: event.defaultPrevented, carried };
  })()`);
  mark = events.length;
  result.hold = {
    quick: await holdThenDrag(LOGIN_ID, { wait: 0 }),
    moved: await holdThenDrag(LOGIN_ID, { wait: 700, move: true }),
    released: await holdThenDrag(LOGIN_ID, { wait: 700, release: true }),
    held: await holdThenDrag(LOGIN_ID, { wait: 700 }),
  };
  assert.deepEqual(result.hold, {
    quick: { pressing: true, lifted: false, refused: true, carried: "" },
    moved: { pressing: true, lifted: false, refused: true, carried: "" },
    released: { pressing: true, lifted: false, refused: true, carried: "" },
    held: { pressing: true, lifted: true, refused: true, carried: "" },
  }, "the page's own drag never carries the value");
  await until("the login ID's drag after the hold", () => events.slice(mark).includes("login-id-drag-ended false"));
  result.holdEvents = events.slice(mark).filter((event) => event.includes("-drag-"));
  assert.deepEqual(result.holdEvents, ["login-id-drag-started", "login-id-drag-ended false"], "only the hold reaches the desktop");
  await until("the login ID's mark gone", () => page.evaluate(`!document.querySelector(".drag-source--dragging")`));
  assert.equal(await page.evaluate(`document.querySelectorAll(".drag-source--pressing, .drag-source--lifted, .drag-source--dragging").length`), 0, "letting go leaves no press behind");
  await until("the hint to hold first", () => screenHas(page, "長押ししてからドラッグしてください"));
  // The desktop runs both drags, so the page's is called off either way; the desktop is asked only after a
  // hold. No button is held here, so that drag ends at once.
  mark = events.length;
  result.passwordHold = { quick: await holdThenDrag(PASSWORD_VALUE, { wait: 0 }) };
  await sleep(500);
  result.passwordHold.quickEvents = events.slice(mark).filter((event) => event.startsWith("password-drag"));
  mark = events.length;
  result.passwordHold.held = await holdThenDrag(PASSWORD_VALUE, { wait: 700 });
  await until("the drag after the hold", () => events.slice(mark).includes("password-drag-ended false"));
  result.passwordHold.heldEvents = events.slice(mark).filter((event) => event.startsWith("password-drag"));
  assert.deepEqual(result.passwordHold, {
    quick: { pressing: true, lifted: false, refused: true, carried: "" }, quickEvents: [],
    held: { pressing: true, lifted: true, refused: true, carried: "" }, heldEvents: ["password-drag-started", "password-drag-ended false"],
  });
  await until("the drag's mark gone", () => page.evaluate(`!document.querySelector(".drag-source--dragging")`));
  // A shown password cannot be dragged as selected text either, wherever the selection begins.
  const textDrag = () => page.evaluate(`(() => { const event = new DragEvent("dragstart", { bubbles: true, cancelable: true }); document.querySelector(".entry-view-field:has(.secret-value) dt").dispatchEvent(event); return event.defaultPrevented ? "refused" : "allowed"; })()`);
  result.textDrag = [await textDrag()];
  for (let press = 0; press < 2; press += 1) await click(page, ".entry-view-field .password-visibility-btn");
  await until("the shown password", () => screenHas(page, "synthetic-drag-password"));
  result.textDrag.push(await textDrag());
  await click(page, ".entry-view-field .password-visibility-btn");
  await until("the hidden password", async () => !await screenHas(page, "synthetic-drag-password"));
  assert.deepEqual(result.textDrag, ["allowed", "refused"]);
  // Going to the tray hides it too, so that it is not on the screen on the way back.
  for (let press = 0; press < 2; press += 1) await click(page, ".entry-view-field .password-visibility-btn");
  await until("the password shown again", () => screenHas(page, "synthetic-drag-password"));
  await page.evaluate(`window.dispatchEvent(new Event("cipher-vault-concealed"))`);
  await until("the password hidden for the tray", async () => !await screenHas(page, "synthetic-drag-password"));
  await sleep(500);
  await screenshot(page, screenshotDirectory, "tauri-shell-drag-handle");
  await page.evaluate(`window.passwordManager.lockVault(${JSON.stringify(dragSession)})`);
  await until("the lock screen", () => lockScreenShown(page));
  result.dragLocked = { drag: await drag(draggable.id), loginId: await dragId(draggable.id), setting: await settle(page, `window.passwordManager.setPasswordDrag(false, ${JSON.stringify(dragSession)})`), handles: await handles() };
  assert.deepEqual(result.dragLocked, { drag: { error: "locked" }, loginId: { error: "locked" }, setting: { error: "locked" }, handles: 0 });
  await submitPassword(page, NEW_PASSWORD, false);
  await until("unlocked again", async () => (await status(page)).isUnlocked && !(await lockScreenShown(page)));
  const lastSession = JSON.stringify((await status(page)).sessionId);
  assert.equal((await page.evaluate(`window.passwordManager.setPasswordDrag(false, ${lastSession})`)).dragPassword, false);
  assert.deepEqual(await settle(page, `window.passwordManager.dragEntryPassword(${JSON.stringify(draggable.id)}, ${lastSession})`), { error: "dragDisabled" });

  // ---- The recovery key: off at first, shown once, on only after it is entered again, and gone from the screen with a lock.
  const RECOVERED_PASSWORD = "synthetic-shell-recovered-password";
  const RECOVERY_DIALOG = ".recovery-key-dialog[open]";
  const recoveryState = async () => (await status(page)).recoveryKey;
  const openRecoverySettings = async () => {
    await menu(page, "ツール", "設定…");
    await until("the recovery key's setting", () => page.evaluate(`!!document.querySelector(".settings-dialog[open] .settings-recovery-key")`));
  };
  const settingsButton = (label) => page.evaluate(`[...document.querySelectorAll(".settings-recovery-key button")].find((node) => node.textContent === ${JSON.stringify(label)}).click()`);
  const dialogButton = (selector) => click(page, `${RECOVERY_DIALOG} ${selector}`);
  const dialogSays = (text) => page.evaluate(`document.querySelector(${JSON.stringify(RECOVERY_DIALOG)})?.innerText.includes(${JSON.stringify(text)}) ?? false`);
  const authorize = async (password) => {
    await until("the master password's field", () => page.evaluate(`!!document.querySelector('${RECOVERY_DIALOG} input[name="recovery-master"]:not(:disabled)')`));
    await type(page, `${RECOVERY_DIALOG} input[name="recovery-master"]`, password);
    await dialogButton(".dialog-footer button[type=submit]");
  };
  const shownKey = async () => {
    await until("the shown key", () => page.evaluate(`document.querySelectorAll(".recovery-key-lines li").length === 4`), 60000);
    return page.evaluate(`[...document.querySelectorAll(".recovery-key-lines li .mono")].map((node) => node.textContent)`);
  };
  const enterKey = async (text) => {
    await until("the field for the key", () => page.evaluate(`!!document.querySelector("${RECOVERY_DIALOG} textarea:not(:disabled)")`));
    await type(page, `${RECOVERY_DIALOG} textarea`, text);
    await dialogButton(".dialog-footer button[type=submit]");
  };
  const closeDialogs = async () => {
    await dialogButton(".dialog-footer .btn--primary");
    await until("the closed recovery dialog", () => page.evaluate(`!document.querySelector(".recovery-key-dialog")`));
    await click(page, '.settings-dialog button[aria-label="閉じる"]');
    await until("the settings closed", () => page.evaluate(`!document.querySelector("dialog[open]")`));
  };
  const wrongSymbol = (line) => (line[0] === "0" ? "1" : "0") + line.slice(1);

  assert.deepEqual(await recoveryState(), { enabled: false });
  await openRecoverySettings();
  await page.evaluate(`document.querySelector(".settings-recovery-key").scrollIntoView({ block: "center" })`);
  await sleep(300);
  await screenshot(page, screenshotDirectory, "tauri-shell-recovery-setting");
  await settingsButton("有効にする");
  await authorize("synthetic-wrong-password");
  await until("the refusal", () => dialogSays("マスターパスワードが正しくありません"));
  await screenshot(page, screenshotDirectory, "tauri-shell-recovery-authorize");
  await authorize(NEW_PASSWORD);
  const firstKey = await shownKey();
  assert.equal(firstKey.every((line) => /^[0-9A-HJKMNP-TV-Z]{5}(-[0-9A-HJKMNP-TV-Z]{5}){2}$/.test(line)), true, "four lines of Crockford Base32");
  assert.deepEqual(await recoveryState(), { enabled: false }, "shown is not yet on");
  // The copied key does not go through a selection on the page, and the saved file holds the same lines.
  await dialogButton(".recovery-key-actions button:nth-of-type(1)");
  await until("the copy notice", () => dialogSays("30秒後にクリップボードから消します"));
  await dialogButton(".recovery-key-actions button:nth-of-type(2)");
  await until("the save notice", () => dialogSays("保存しました。"));
  await sleep(300);
  await screenshot(page, screenshotDirectory, "tauri-shell-recovery-shown");
  const firstKeyId = await page.evaluate(`document.querySelector(".recovery-key-id .mono").textContent`);
  const kit = readFileSync(path.join(downloads, `CIPHER-VAULT-recovery-key-${firstKeyId}.txt`), "utf8");
  assert.equal(firstKey.every((line, index) => kit.includes(`${index + 1}: ${line}\r\n`)), true, "the kit holds the four lines");
  // Closing asks first, since the key is shown only once; the safe answer keeps it.
  await dialogButton('button[aria-label="閉じる"]');
  await until("the question", () => page.evaluate(`!!document.querySelector(".confirm-dialog[open]")`));
  await click(page, "[data-confirm-cancel]");
  await until("the key kept", () => page.evaluate(`!document.querySelector(".confirm-dialog") && document.querySelectorAll(".recovery-key-lines li").length === 4`));
  await dialogButton(".dialog-footer .btn--primary");
  await until("the field to enter it again", () => page.evaluate(`!!document.querySelector("${RECOVERY_DIALOG} textarea")`));
  assert.equal(await dialogSays(firstKey[0]), false, "the key is not on the screen while it is entered");
  await enterKey([firstKey[0], firstKey[1], wrongSymbol(firstKey[2]), firstKey[3]].join("\n"));
  await until("the wrong line", () => dialogSays("リカバリーキーの3行目が正しくありません"));
  await screenshot(page, screenshotDirectory, "tauri-shell-recovery-wrong-line");
  await enterKey(firstKey.slice(0, 3).join("\n"));
  await until("the missing line", () => dialogSays("リカバリーキーを4行すべて"));
  assert.deepEqual(await recoveryState(), { enabled: false });
  // As the saved file numbers them, and in lower case.
  await enterKey(firstKey.map((line, index) => `${index + 1}: ${line.toLowerCase()}`).join("\n"));
  await until("the key turned on", () => dialogSays("リカバリーキーを有効にしました"));
  assert.deepEqual(await recoveryState(), { enabled: true, keyId: firstKeyId });
  await sleep(300);
  await screenshot(page, screenshotDirectory, "tauri-shell-recovery-on");
  await closeDialogs();
  const keyInFiles = (lines) => vaultFiles().some((file) => lines.some((line) => readFileSync(file).includes(Buffer.from(line))));
  assert.equal(keyInFiles(firstKey), false, "the key is not stored in the data folder");
  assert.equal(events.some((event) => firstKey.some((line) => event.includes(line))), false, "nor written to the log");
  assert.ok(vaultFiles().some((file) => path.basename(file) === "before-v6.sqlite"), "the vault as it was is kept");

  // Recovery from the lock screen. The vault stays locked, and only the new password opens it.
  const lockNow = async () => {
    await page.evaluate(`window.passwordManager.lockVault(${JSON.stringify((await status(page)).sessionId)})`);
    await until("the lock screen", () => lockScreenShown(page));
  };
  const recover = async (lines, password, again = password) => {
    await until("the way to recover", () => page.evaluate(`!!document.querySelector(".lock-forgot, .lock-panel textarea:not(:disabled)")`));
    // The screen polls the session every second, and a stale session id would be refused.
    await sleep(1500);
    await page.evaluate(`void (document.querySelector(".lock-panel textarea") ?? document.querySelector(".lock-forgot").click())`);
    await until("the recovery form", () => page.evaluate(`!!document.querySelector(".lock-panel textarea:not(:disabled)")`));
    await type(page, ".lock-panel textarea", lines.join("\n"));
    await type(page, '.lock-panel input[name="new-master"]', password);
    await type(page, '.lock-panel input[name="new-master-again"]', again);
    await click(page, '.lock-panel button[type="submit"]');
  };
  await lockNow();
  await page.evaluate(`document.querySelector(".lock-forgot").click()`);
  await until("the recovery form", () => page.evaluate(`!!document.querySelector(".lock-panel textarea")`));
  await sleep(300);
  await screenshot(page, screenshotDirectory, "tauri-shell-recovery-lock-screen");
  // What is typed here cannot be copied out, and locking again takes it all away.
  await type(page, ".lock-panel textarea", firstKey.join("\n"));
  await type(page, '.lock-panel input[name="new-master"]', RECOVERED_PASSWORD);
  assert.equal(await page.evaluate(`["copy", "cut"].every((kind) => !document.querySelector(".lock-panel textarea").dispatchEvent(new ClipboardEvent(kind, { bubbles: true, cancelable: true })))`), true, "the key's field refuses copy and cut");
  await page.evaluate(`window.passwordManager.lockVault(${JSON.stringify((await status(page)).sessionId)})`);
  await until("the form emptied by another lock", () => page.evaluate(`!!document.querySelector('.lock-panel input[name="master"]') && !document.querySelector(".lock-panel textarea")`));
  await page.evaluate(`document.querySelector(".lock-forgot").click()`);
  await until("the empty recovery form", () => page.evaluate(`document.querySelector(".lock-panel textarea")?.value === "" && document.querySelector('.lock-panel input[name="new-master"]').value === ""`));
  await click(page, ".lock-panel .lock-forgot");
  // An error from before the recovery does not cover its result.
  await submitPassword(page, "synthetic-wrong-password", false);
  await until("the refusal before the recovery", () => screenHas(page, "マスターパスワードが正しくありません"));
  await recover(firstKey, RECOVERED_PASSWORD, "synthetic-shell-another-password");
  await until("the mismatch", () => screenHas(page, "入力した2つの新しいマスターパスワードが一致しません"));
  await recover([wrongSymbol(firstKey[0]), ...firstKey.slice(1)], RECOVERED_PASSWORD);
  await until("the wrong line", () => screenHas(page, "リカバリーキーの1行目が正しくありません"));
  await recover(firstKey, RECOVERED_PASSWORD);
  await until("the recovered vault", () => screenHas(page, "新しいマスターパスワードを設定しました"), 60000);
  assert.equal(await screenHas(page, "マスターパスワードが正しくありません"), false, "the earlier error is gone");
  assert.equal((await status(page)).isUnlocked, false, "recovering does not open the vault");
  assert.deepEqual(await recoveryState(), { enabled: true, keyId: firstKeyId }, "the key stays valid");
  await screenshot(page, screenshotDirectory, "tauri-shell-recovered");
  await submitPassword(page, NEW_PASSWORD, false);
  await until("the refusal of the forgotten password", () => screenHas(page, "マスターパスワードが正しくありません"));
  await submitPassword(page, RECOVERED_PASSWORD, false);
  await until("the list after the recovery", async () => !(await lockScreenShown(page)) && (await screenHas(page, "画面で追加")));
  const recoveredSession = JSON.stringify((await status(page)).sessionId);
  assert.equal((await page.evaluate(`window.passwordManager.fetchEntry(${JSON.stringify(carried.id)}, ${recoveredSession})`)).password, generated, "the items are as they were");

  // Giving up a new key closes it and leaves the key in use; so does a lock while it is shown.
  await openRecoverySettings();
  await settingsButton("再発行");
  await authorize(RECOVERED_PASSWORD);
  await shownKey();
  await dialogButton('button[aria-label="閉じる"]');
  await until("the question", () => page.evaluate(`!!document.querySelector(".confirm-dialog[open]")`));
  await click(page, "[data-confirm-accept]");
  await until("the new key given up", () => page.evaluate(`!document.querySelector(".recovery-key-dialog") && !document.querySelector(".recovery-key-lines")`));
  assert.deepEqual(await recoveryState(), { enabled: true, keyId: firstKeyId });
  await settingsButton("再発行");
  await authorize(RECOVERED_PASSWORD);
  const droppedKey = await shownKey();
  const droppedPrepared = await settle(page, `window.passwordManager.prepareRecoveryKey({ masterPassword: ${JSON.stringify(RECOVERED_PASSWORD)} }, ${recoveredSession})`);
  await lockNow();
  assert.equal(await page.evaluate(`[document.querySelectorAll(".recovery-key-dialog, dialog[open]").length, ${JSON.stringify(droppedKey)}.some((line) => document.body.innerHTML.includes(line))].join()`), "0,false", "a lock takes the key off the screen");
  const lateConfirm = await settle(page, `window.passwordManager.confirmRecoveryKey(${JSON.stringify({ preparedId: droppedPrepared.value.preparedId, recoveryKey: droppedPrepared.value.lines.join("\n") })}, ${recoveredSession})`);
  assert.ok(["locked", "changed"].includes(lateConfirm.error), `a key from before the lock: ${JSON.stringify(lateConfirm)}`);
  assert.deepEqual(await recoveryState(), { enabled: true, keyId: firstKeyId });

  // Reissued: the old key is refused and the new one works.
  await submitPassword(page, RECOVERED_PASSWORD, false);
  await until("unlocked again", async () => (await status(page)).isUnlocked && !(await lockScreenShown(page)));
  await openRecoverySettings();
  await settingsButton("再発行");
  await authorize(RECOVERED_PASSWORD);
  const secondKey = await shownKey();
  await dialogButton(".dialog-footer .btn--primary");
  await enterKey(firstKey.join("\n"));
  await until("the refusal of the old key", () => dialogSays("表示したリカバリーキーと一致しません"));
  await enterKey(secondKey.join("\n"));
  await until("the reissued key", () => dialogSays("リカバリーキーを再発行しました"));
  await closeDialogs();
  assert.notEqual((await recoveryState()).keyId, firstKeyId);
  // The master password's change says that the key will not work for the changed vault.
  await menu(page, "ツール", "マスターパスワードを変更…");
  await until("the warning about the key", () => screenHas(page, "今のリカバリーキーは、変更後の保管庫では使えません"));
  await sleep(300);
  await screenshot(page, screenshotDirectory, "tauri-shell-recovery-rekey-warning");
  await click(page, '.vault-maintenance-dialog button[aria-label="閉じる"]');
  await lockNow();
  await recover(firstKey, NEW_PASSWORD);
  await until("the refusal of the old key", () => screenHas(page, "このリカバリーキーでは保管庫を開けません"));
  await recover(secondKey, NEW_PASSWORD);
  await until("the recovered vault", () => screenHas(page, "新しいマスターパスワードを設定しました"), 60000);
  await submitPassword(page, NEW_PASSWORD, false);
  await until("unlocked again", async () => (await status(page)).isUnlocked && !(await lockScreenShown(page)));

  // Turned off: the lock screen says there is no way back, and the desktop refuses the key too.
  await openRecoverySettings();
  await settingsButton("無効にする");
  await until("the warning", () => dialogSays("開く方法がなくなります"));
  await sleep(300);
  await screenshot(page, screenshotDirectory, "tauri-shell-recovery-disable");
  await authorize(NEW_PASSWORD);
  await until("the key turned off", () => dialogSays("リカバリーキーを無効にしました"));
  await closeDialogs();
  assert.deepEqual(await recoveryState(), { enabled: false });
  await lockNow();
  await page.evaluate(`document.querySelector(".lock-forgot").click()`);
  await until("no way back", () => screenHas(page, "リカバリーキーが有効になっていません"));
  await screenshot(page, screenshotDirectory, "tauri-shell-recovery-unavailable");
  const offSession = JSON.stringify((await status(page)).sessionId);
  result.recoverWhenOff = await settle(page, `window.passwordManager.recoverVault(${JSON.stringify({ recoveryKey: secondKey.join("\n"), newMasterPassword: RECOVERED_PASSWORD, confirmNewMasterPassword: RECOVERED_PASSWORD })}, ${offSession})`);
  assert.deepEqual(result.recoverWhenOff, { error: "recoveryKeyNotEnabled" });
  await click(page, ".lock-panel button[data-first]");
  await submitPassword(page, NEW_PASSWORD, false);
  await until("unlocked again", async () => (await status(page)).isUnlocked && !(await lockScreenShown(page)));
  assert.equal(keyInFiles([...firstKey, ...secondKey, ...droppedKey]), false);
  result.recoveryKey = { enabled: true, recovered: true, reissued: true, disabled: true };

  // ---- Windows Hello, with a stand-in for the prompt: off at first, on only with the master password and the prompt,
  // it opens a locked vault, and the master password always works instead.
  const HELLO_DIALOG = ".hello-dialog[open]";
  const helloFile = path.join(data, "windows-hello.json");
  const answer = (text) => writeFileSync(helloAnswer, text);
  const helloState = async () => (await status(page)).windowsHello;
  const openHelloSettings = async () => {
    await menu(page, "ツール", "設定…");
    await until("the Windows Hello setting", () => page.evaluate(`!!document.querySelector(".settings-dialog[open] .settings-hello button")`));
    await sleep(500);
  };
  const helloButton = (label) => page.evaluate(`[...document.querySelectorAll(".settings-hello button")].find((node) => node.textContent === ${JSON.stringify(label)}).click()`);
  const helloSays = (text) => page.evaluate(`document.querySelector(${JSON.stringify(HELLO_DIALOG)})?.innerText.includes(${JSON.stringify(text)}) ?? false`);
  const submitHello = async (password) => {
    await until("the master password's field", () => page.evaluate(`!!document.querySelector('${HELLO_DIALOG} input[name="hello-master"]:not(:disabled)')`));
    await type(page, `${HELLO_DIALOG} input[name="hello-master"]`, password);
    await click(page, `${HELLO_DIALOG} .dialog-footer button[type=submit]`);
  };
  const closeHello = async () => {
    await click(page, `${HELLO_DIALOG} .dialog-footer .btn--primary`);
    await until("the closed dialog", () => page.evaluate(`!document.querySelector(".hello-dialog")`));
    await click(page, '.settings-dialog button[aria-label="閉じる"]');
    await until("the settings closed", () => page.evaluate(`!document.querySelector("dialog[open]")`));
  };
  const helloUnlockButton = () => page.evaluate(`!!document.querySelector(".lock-hello:not(:disabled)")`);
  const clickHello = async () => {
    await until("the Windows Hello button", helloUnlockButton);
    // The screen polls the session every second, and a stale session id would be refused.
    await sleep(1500);
    await click(page, ".lock-hello");
  };
  const unlockedScreen = async () => (await status(page)).isUnlocked && !(await lockScreenShown(page));

  // Not set up on this PC: the setting says so, and the desktop refuses too.
  answer("notSetUp");
  assert.deepEqual(await helloState(), { state: "off" });
  await openHelloSettings();
  await until("the reason", () => screenHas(page, "Windows Helloを使う準備ができていません"));
  assert.equal(await page.evaluate(`document.querySelector(".settings-hello button").disabled`), true);
  const enableHello = async (password) => settle(page, `window.passwordManager.enableHello({ masterPassword: ${JSON.stringify(password)}, maxAgeHours: 24 }, ${JSON.stringify((await status(page)).sessionId)})`);
  assert.deepEqual(await enableHello(NEW_PASSWORD), { error: "helloUnavailable" });
  await click(page, '.settings-dialog button[aria-label="閉じる"]');
  await until("the settings closed", () => page.evaluate(`!document.querySelector("dialog[open]")`));

  answer("ok");
  await openHelloSettings();
  await page.evaluate(`document.querySelector(".settings-hello").scrollIntoView({ block: "center" })`);
  await screenshot(page, screenshotDirectory, "tauri-shell-hello-setting");
  await helloButton("有効にする");
  await submitHello("synthetic-wrong-password");
  await until("the refusal", () => helloSays("マスターパスワードが正しくありません"));
  answer("cancel");
  await submitHello(NEW_PASSWORD);
  await until("the canceled prompt", () => helloSays("Windows Helloの確認がキャンセルされました"));
  assert.deepEqual(await helloState(), { state: "off" }, "the master password alone does not turn it on");
  assert.equal(vaultFiles().includes(helloFile), false);
  answer("ok");
  await submitHello(NEW_PASSWORD);
  await until("Windows Hello on", () => helloSays("Windows Helloを有効にしました"));
  await screenshot(page, screenshotDirectory, "tauri-shell-hello-on");
  assert.deepEqual(await helloState(), { state: "on", ready: true, maxAgeHours: 24 });
  await closeHello();

  // A lock takes everything off the screen; Windows Hello opens the vault, and a canceled prompt leaves it locked.
  await lockNow();
  answer("cancel");
  await clickHello();
  await until("the canceled prompt", () => screenHas(page, "Windows Helloの確認がキャンセルされました"));
  assert.equal((await status(page)).isUnlocked, false);
  await screenshot(page, screenshotDirectory, "tauri-shell-hello-lock-screen");
  answer("ok");
  await clickHello();
  await until("the vault opened with Windows Hello", unlockedScreen);
  await until("the list", () => screenHas(page, "画面で追加"));

  // What matters most still needs the master password, after Windows Hello too.
  const helloSession = JSON.stringify((await status(page)).sessionId);
  const wrong = JSON.stringify("synthetic-wrong-password");
  for (const call of [
    `exportBackup({ masterPassword: ${wrong}, passphrase: ${JSON.stringify(BACKUP_PASSPHRASE)} }, ${helloSession})`,
    `prepareRecoveryKey({ masterPassword: ${wrong} }, ${helloSession})`,
    `setHelloMaxAge({ masterPassword: ${wrong}, maxAgeHours: 12 }, ${helloSession})`,
    `disableHello({ masterPassword: ${wrong} }, ${helloSession})`
  ]) {
    assert.deepEqual(await settle(page, `window.passwordManager.${call}`), { error: "wrongMasterPassword" }, call);
    // A correct password in between keeps the wrong ones from adding up to a wait.
    assert.equal((await settle(page, `window.passwordManager.setHelloMaxAge({ masterPassword: ${JSON.stringify(NEW_PASSWORD)}, maxAgeHours: 24 }, ${helloSession})`)).value.windowsHello.state, "on");
  }
  assert.deepEqual(await settle(page, `window.passwordManager.exportBackup({ passphrase: ${JSON.stringify(BACKUP_PASSPHRASE)} }, ${helloSession})`).then(({ error }) => typeof error), "string", "a backup without the master password is refused");

  // While the prompt is open, a lock or the master password wins. The stand-in does not answer by itself within these
  // checks; that a late answer is refused is checked in the core's own tests.
  await lockNow();
  answer("slow");
  await clickHello();
  await until("the prompt", () => screenHas(page, "Windows Helloで確認しています"));
  await sleep(1000);
  assert.deepEqual(await settle(page, `window.passwordManager.unlockWithHello(${JSON.stringify((await status(page)).sessionId)})`), { error: "helloBusy" }, "the prompt is open");
  await page.evaluate(`window.passwordManager.lockVault(${JSON.stringify((await status(page)).sessionId)})`);
  await sleep(1500);
  assert.equal((await status(page)).isUnlocked, false, "an answer from before a lock does not open the vault");
  await clickHello();
  await until("the prompt", () => screenHas(page, "Windows Helloで確認しています"));
  await type(page, 'input[aria-label="マスターパスワード"]', NEW_PASSWORD);
  await click(page, 'button[type="submit"]');
  await until("the vault opened with the master password", unlockedScreen, 20000);
  await sleep(1500);
  assert.equal(await page.evaluate(`!!document.querySelector("[role=alert]")`), false, "the prompt given up leaves no error behind");
  assert.equal((await status(page)).isUnlocked, true);

  // The Windows key is gone, as after a PIN reset: the master password opens the vault, and the setting says what to do.
  await lockNow();
  answer("missing");
  await clickHello();
  await until("the missing key", () => screenHas(page, "Windows Helloの鍵が見つかりません"));
  await until("the way on", () => screenHas(page, "Windows Helloでは開けなくなりました"));
  assert.deepEqual(await helloState(), { state: "invalid" });
  answer("ok");
  await submitPassword(page, NEW_PASSWORD, false);
  await until("unlocked again", unlockedScreen);
  assert.deepEqual(await helloState(), { state: "invalid" }, "it does not come back by itself");
  await openHelloSettings();
  await screenshot(page, screenshotDirectory, "tauri-shell-hello-invalid");
  await helloButton("有効にする");
  await submitHello(NEW_PASSWORD);
  await until("Windows Hello on", () => helloSays("Windows Helloを有効にしました"));
  await closeHello();

  // The desktop stops answering, so the screen locks by itself. The desktop then locks too, instead of keeping the
  // key behind the lock screen, and Windows Hello opens the vault again.
  setSuspended(child.pid, true);
  try { await until("the screen locked by itself", () => lockScreenShown(page), 20000); }
  finally { setSuspended(child.pid, false); }
  await until("the desktop locked too", async () => !(await status(page)).isUnlocked);
  await clickHello();
  await until("the vault opened with Windows Hello", unlockedScreen);

  // The time is changed with the master password, and turning it off removes the file.
  await openHelloSettings();
  await helloButton("変更");
  await choose(page, `${HELLO_DIALOG} select`, "start");
  await submitHello(NEW_PASSWORD);
  await until("the changed time", () => helloSays("設定を変更しました"));
  assert.deepEqual(await helloState(), { state: "on", ready: true, maxAgeHours: null });
  await closeHello();
  await menu(page, "ツール", "マスターパスワードを変更…");
  await until("the warning about Windows Hello", () => screenHas(page, "この操作のあと、Windows Helloは無効になります"));
  await click(page, '.vault-maintenance-dialog button[aria-label="閉じる"]');
  assert.equal(vaultFiles().includes(helloFile), true);
  await openHelloSettings();
  await helloButton("無効にする");
  await submitHello(NEW_PASSWORD);
  await until("Windows Hello off", () => helloSays("Windows Helloを無効にしました"));
  await closeHello();
  assert.deepEqual(await helloState(), { state: "off" });
  assert.equal(vaultFiles().includes(helloFile), false);
  await lockNow();
  assert.equal(await page.evaluate(`!!document.querySelector(".lock-hello")`), false);
  assert.ok((await settle(page, `window.passwordManager.unlockWithHello(${JSON.stringify((await status(page)).sessionId)})`)).error, "refused when off");
  await submitPassword(page, NEW_PASSWORD, false);
  await until("unlocked again", unlockedScreen);

  // It is on when the app closes, so the next start can show that the master password is needed first.
  assert.equal((await enableHello(NEW_PASSWORD)).value.windowsHello.ready, true);
  result.windowsHello = { enabled: true, unlocked: true, canceled: true, lost: true, disabled: true };

  // ---- With the tray turned off, closing the window locks the vault, clears this app's copy and exits.
  await menu(page, "ツール", "設定…");
  await settingsTab(page, "window");
  // Waits for the opening, so the switch read is not the one left from the last time the dialog was open.
  await until("the tray settings read", () => page.evaluate(`!!document.querySelector(".settings-dialog[open]") && [...document.querySelectorAll(".settings-dialog input[type=checkbox]")].length === 4 && !document.querySelector(${JSON.stringify(TRAY_SWITCH)}).disabled`));
  await click(page, TRAY_SWITCH);
  await until("the tray turned off", () => settingsSay(page, "ウィンドウを閉じるとアプリを終了します"));
  await closeSettings(page);
  await until("the close button that quits", () => page.evaluate(`!document.querySelector("dialog[open]") && document.querySelector(".window-control--close").getAttribute("aria-label") === "閉じる"`));
  assert.equal(JSON.parse(readFileSync(prefsFile, "utf8")).closeToTray, false);
  assert.deepEqual(await copy(), { value: null });
  mark = events.length;
  // The window has no native frame, so it closes through the title bar's own button.
  await page.evaluate(`document.querySelector(".window-control--close").click()`).catch(() => undefined);
  await until("the app to exit", () => child.exitCode !== null);
  const exitReports = [...new Set(events.slice(mark).filter((event) => event !== "renderer-gone" && !event.startsWith("tray-state ")))];
  result.exit = { exitCode: child.exitCode, reports: exitReports };
  assert.deepEqual(result.exit, { exitCode: 0, reports: ["vault-locked window-closed", "clipboard-clear", "tray-removed", "exit-complete"] });

  // ---- Shorter runs on the same folder, each ending the app another way.
  // A start at sign-in waits in the tray, locked, and the tray's "アプリを終了" ends it.
  result.signIn = await briefRun(PORT + 1, ["--autostart"], async (runPage, run) => {
    const state = { started: run.events.includes("started-in-tray"), shown: windowShown(run.child.pid),
      visibility: await runPage.evaluate("document.visibilityState"), unlocked: (await status(runPage)).isUnlocked };
    writeFileSync(trayFile, "quit");
    return state;
  });
  assert.deepEqual(result.signIn, { started: true, shown: false, visibility: "hidden", unlocked: false, exitCode: 0,
    reports: ["tray-command quit", "quit-requested tray", "vault-locked window-closed", "tray-removed", "exit-complete"] });
  // Windows ending the session (sign-out, shutdown, restart) ends an app kept in the tray, locked and cleared.
  result.endSession = await briefRun(PORT + 2, [], async (runPage, run) => {
    // Windows Hello stayed on, but a new start needs the master password first.
    assert.deepEqual((await status(runPage)).windowsHello, { state: "on", ready: false, maxAgeHours: 24 });
    await until("what to do", () => screenHas(runPage, "今回はマスターパスワードが必要です"));
    assert.equal(await runPage.evaluate(`!!document.querySelector(".lock-hello")`), false);
    assert.deepEqual(await settle(runPage, `window.passwordManager.unlockWithHello(${JSON.stringify((await status(runPage)).sessionId)})`), { error: "quickUnlockUnavailable" });
    await submitPassword(runPage, NEW_PASSWORD, false);
    await until("the unlocked screen", async () => (await status(runPage)).isUnlocked);
    assert.equal((await status(runPage)).windowsHello.ready, true);
    const session = JSON.stringify((await status(runPage)).sessionId);
    // The main run turned the tray off; it goes back on, this time without the notice.
    await runPage.evaluate(`window.passwordManager.setDesktopSettings({ closeToTray: true, trayNotice: false, autostart: false }, ${session})`);
    assert.deepEqual(await settle(runPage, `window.passwordManager.copyText("synthetic-clipboard-value", ${session})`), { value: null });
    await click(runPage, ".window-control--close");
    await until("the window in the tray", () => run.events.includes("window-hidden"));
    await sleep(300);
    assert.equal(run.events.includes("tray-notice"), false, "no notice when it is turned off");
    sendOsMessage(run.events.find((event) => event.startsWith("os-window ")).split(" ")[1], [WM_ENDSESSION, 1]);
    return {};
  });
  assert.deepEqual(result.endSession, { exitCode: 0, reports: ["vault-locked window-closed", "clipboard-clear", "quit-requested end-session", "tray-removed", "exit-complete"] });
  // The ツール menu's "アプリを終了" ends it from the screen.
  result.quitFromScreen = await briefRun(PORT + 3, [], async (runPage) => {
    await submitPassword(runPage, NEW_PASSWORD, false);
    await until("the unlocked screen", async () => (await status(runPage)).isUnlocked);
    await menu(runPage, "ツール", "アプリを終了").catch(() => undefined);
    return {};
  });
  assert.deepEqual(result.quitFromScreen, { exitCode: 0, reports: ["quit-requested screen", "vault-locked window-closed", "tray-removed", "exit-complete"] });
  console.log(JSON.stringify(result, null, 2));
} catch (error) {
  if (page) await screenshot(page, screenshotDirectory, "tauri-shell-failure").catch(() => undefined);
  console.error(JSON.stringify({ stderr: errors.join(""), events, console: [...new Set(page?.messages ?? [])] }));
  // Without a page there is nothing else to report, so show whether WebView2 got the debugging argument.
  if (!page) {
    try {
      console.error(powershell(`Get-CimInstance Win32_Process -Filter "Name='msedgewebview2.exe'" | ForEach-Object { "$($_.ProcessId) $($_.ParentProcessId) $($_.CommandLine)" } | Select-Object -First 3`));
      console.error(powershell(`Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object LocalPort -ge 9000 | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) $($_.OwningProcess)" }`));
    } catch (diagnosis) { console.error(String(diagnosis)); }
  }
  throw error;
} finally {
  page?.close();
  child.kill();
  await until("the app to exit", () => child.exitCode !== null || child.signalCode !== null).catch(() => undefined);
  // WebView2's helper processes release the profile a moment after the app exits.
  rmSync(base, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
}
