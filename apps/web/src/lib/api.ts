import type {
  AutoLockPayload, BackupExportPayload, DesktopSettingsPayload, GlobalShortcutPayload, BackupRestorePayload, BackupFile, EntriesGroupPayload, EntryIcon, LanguageSetting, SecurityAudit,
  PasswordGenerationOptions, PasswordGenerationResult, PasswordManagerDesktopApi,
  VaultEntry, VaultEntrySummary, VaultEntryUpsertPayload,
  PreparedRecoveryKeyPayload, RecoveryKeyAuthorizationPayload, RecoveryKeyConfirmPayload,
  VaultRecoverPayload, VaultSetupPayload, VaultStatus, VaultUnlockPayload, VaultMaintenancePayload, WindowsHelloPayload
} from "@password-manager/shared/types";
import { AppError } from "./i18n/errors";
import { VaultClientSession, VaultSessionChangedError } from "./vault-client-session";

const session = new VaultClientSession();

// The desktop app (apps/desktop/src/desktop-api.js) installs this API before the screen loads.
// Without it the screen has no vault to talk to.
function desktop(): PasswordManagerDesktopApi {
  const api = typeof window === "undefined" ? undefined : window.passwordManager;
  if (!api) throw new AppError("openInApp");
  return api;
}

async function answered(request: Promise<VaultStatus>) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      request,
      new Promise<never>((_resolve, reject) => { timer = setTimeout(() => reject(new AppError("statusUnavailable")), 5000); })
    ]);
  } finally { clearTimeout(timer); }
}

async function readStatus() { return answered(desktop().fetchVaultStatus()); }

let settling: Promise<unknown> | null = null;
/**
 * Locks the desktop too when only this view is locked. Otherwise the key stays in memory behind the lock
 * screen, and Windows Hello is refused because the vault is still open. An unlock waits for it and is given up when
 * it fails, because another lock may have come in between.
 */
export async function settleDesktopLock(): Promise<void> {
  const id = session.sessionToLock;
  if (!settling && id) {
    settling = session.change(() => answered(desktop().lockVault(id))).finally(() => { settling = null; });
  }
  await settling;
}

/** Tried again after every poll until the desktop has locked. */
function settleInBackground() { settleDesktopLock().catch(() => undefined); }

export function fetchVaultStatus() { return session.readStatus(readStatus); }

/** Shows the lock screen without waiting for the desktop, for when the state cannot be read. */
export function lockViewLocally() { session.lockLocally(); settleInBackground(); }

export function runVaultMaintenance(payload: VaultMaintenancePayload) {
  return session.maintain((id) => desktop().runVaultMaintenance(payload, id), readStatus).finally(settleInBackground);
}

export async function cancelVaultMaintenance(sourceSessionId: string) {
  const state = await fetchVaultStatus();
  if (state.sessionId !== sourceSessionId && state.maintenance?.sourceSessionId !== sourceSessionId) return { state, requested: false };
  return { state: await session.change(() => answered(desktop().lockVault(state.sessionId))), requested: true };
}

export function observeVaultStatus(listener: (state: VaultStatus) => void) {
  let alive = true;
  let reading = false;
  // Set when the desktop announced a change during a read, so it is read once more afterwards.
  let again = false;
  const unsubscribe = session.subscribe(listener);
  const poll = async (announced = false) => {
    // A window in the tray is not drawn, so it reads only when the desktop announces a lock or an
    // unlock (onVaultState), and when the visibility changes as it comes back.
    // A lock the desktop still owes is followed up even there.
    if (!alive || (!announced && document.visibilityState === "hidden" && !session.sessionToLock)) return;
    // One read at a time, so an older answer never lands after a newer one.
    if (reading) { again ||= announced; return; }
    reading = true;
    try { await fetchVaultStatus(); }
    catch (error) { if (alive && !(error instanceof VaultSessionChangedError)) session.lockLocally(); }
    finally { reading = false; }
    settleInBackground();
    if (again) { again = false; void poll(true); }
  };
  const desktopUnsubscribe = window.passwordManager?.onVaultState(() => { void poll(true); });
  void poll();
  // Polling/status reads never count as activity. Desktop events give immediate updates.
  const timer = window.setInterval(() => { void poll(); }, 1000);
  const refresh = () => { void poll(); };
  window.addEventListener("focus", refresh);
  document.addEventListener("visibilitychange", refresh);
  return () => {
    alive = false;
    unsubscribe(); desktopUnsubscribe?.();
    window.clearInterval(timer);
    window.removeEventListener("focus", refresh);
    document.removeEventListener("visibilitychange", refresh);
  };
}

export function setupVault(payload: VaultSetupPayload) {
  return session.change((id) => desktop().setupVault(payload, id));
}
export async function unlockVault(payload: VaultUnlockPayload) {
  // A lock still owed would cancel this unlock, so it goes first.
  await settleDesktopLock();
  return session.change((id) => desktop().unlockVault(payload, id));
}
/** Asks Windows Hello. The master password can open the vault meanwhile, and this is then given up. */
export async function unlockWithHello() {
  await settleDesktopLock();
  return session.change((id) => desktop().unlockWithHello(id));
}
/** Sets a new master password with the recovery key. The vault stays locked. */
export function recoverVault(payload: VaultRecoverPayload) {
  return session.change((id) => desktop().recoverVault(payload, id));
}
export function lockVault() {
  session.requireSessionId();
  session.lockLocally();
  // An unlock asked for right away waits for this lock as well.
  return settleDesktopLock();
}

function run<T>(action: (sessionId: string) => Promise<T>) { return session.run(action, readStatus).finally(settleInBackground); }

export function recordVaultActivity() {
  return run((id) => desktop().recordVaultActivity(id));
}
export function fetchEntries() {
  return run((id) => desktop().fetchEntries(id));
}
export function fetchEntry(entryId: string) {
  return run((id) => desktop().fetchEntry(entryId, id));
}
export function createEntry(payload: VaultEntryUpsertPayload) {
  return run((id) => desktop().createEntry(payload, id));
}
export function updateEntry(entryId: string, payload: VaultEntryUpsertPayload) {
  return run((id) => desktop().updateEntry(entryId, payload, id));
}
export function deleteEntry(entryId: string) {
  return run((id) => desktop().deleteEntry(entryId, id));
}
export function setEntriesGroup(payload: EntriesGroupPayload) {
  // Rewriting a large v2 vault one entry at a time can outlast the default request timeout.
  return run((id) => desktop().setEntriesGroup(payload, id));
}
export function setEntryIcon(entryId: string, icon: EntryIcon | null) {
  return run((id) => desktop().setEntryIcon(entryId, icon, id));
}
export function setEntryFavorite(entryId: string, favorite: boolean) {
  return run((id) => desktop().setEntryFavorite(entryId, favorite, id));
}
export function recordEntryUse(entryId: string) {
  return run((id) => desktop().recordEntryUse(entryId, id));
}
export function openEntryUrl(entryId: string) {
  return run((id) => desktop().openEntryUrl(entryId, id));
}
export function setAutoLock(payload: AutoLockPayload) {
  return run((id) => desktop().setAutoLock(payload, id));
}
/** Reading needs no session: the state holds no entry data. */
export function getGlobalShortcut() {
  return desktop().getGlobalShortcut();
}
export function setGlobalShortcut(payload: GlobalShortcutPayload) {
  return run((id) => desktop().setGlobalShortcut(payload, id));
}
/** Reading needs no session either: the tray and sign-in settings hold no entry data. */
export function getDesktopSettings() {
  return desktop().getDesktopSettings();
}
export function setDesktopSettings(payload: DesktopSettingsPayload) {
  return run((id) => desktop().setDesktopSettings(payload, id));
}
export function setPasswordDrag(enabled: boolean) {
  return run((id) => desktop().setPasswordDrag(enabled, id));
}
/** The display language is not vault data, so it can be read and changed while locked. */
export function getLanguage() {
  return desktop().getLanguage();
}
export function changeLanguage(setting: LanguageSetting) {
  return desktop().setLanguage(setting);
}
/** What of a login can be dragged into another app. */
export type DragField = "loginId" | "password";
/** Returns once the drag is over, with whether the value went to another window. */
export function dragEntryField(entryId: string, field: DragField) {
  return run((id) => field === "password" ? desktop().dragEntryPassword(entryId, id) : desktop().dragEntryLoginId(entryId, id));
}
/** Quits the app completely. Like closing the window, it needs no session. */
export function quitApp() {
  return desktop().quitApp();
}
export function generatePassword(options: PasswordGenerationOptions = {}) {
  return run((id) => desktop().generatePassword(options, id));
}
export function exportBackup(payload: BackupExportPayload) {
  return run((id) => desktop().exportBackup(payload, id));
}
export function restoreBackup(payload: BackupRestorePayload) {
  return run((id) => desktop().restoreBackup(payload, id));
}
export function auditVault() {
  return run((id) => desktop().auditVault(id));
}
export function prepareRecoveryKey(payload: RecoveryKeyAuthorizationPayload) {
  return run((id) => desktop().prepareRecoveryKey(payload, id));
}
export function confirmRecoveryKey(payload: RecoveryKeyConfirmPayload) {
  return run((id) => desktop().confirmRecoveryKey(payload, id));
}
export function cancelRecoveryKey(payload: PreparedRecoveryKeyPayload) {
  return run((id) => desktop().cancelRecoveryKey(payload, id));
}
export function saveRecoveryKey(payload: PreparedRecoveryKeyPayload) {
  return run((id) => desktop().saveRecoveryKey(payload, id));
}
export function disableRecoveryKey(payload: RecoveryKeyAuthorizationPayload) {
  return run((id) => desktop().disableRecoveryKey(payload, id));
}
/** Reading needs no session: it says only what this PC can do. */
export function getHelloAvailability() {
  return desktop().getHelloAvailability();
}
export function enableHello(payload: WindowsHelloPayload) {
  return run((id) => desktop().enableHello(payload, id));
}
export function setHelloMaxAge(payload: WindowsHelloPayload) {
  return run((id) => desktop().setHelloMaxAge(payload, id));
}
export function disableHello(payload: RecoveryKeyAuthorizationPayload) {
  return run((id) => desktop().disableHello(payload, id));
}
export function copyText(value: string) {
  return run((id) => desktop().copyText(value, id));
}

// The title bar's window buttons. They need no session, as they never reach the vault.
export const windowControls = {
  minimize: () => desktop().minimizeWindow(),
  toggleMaximize: () => desktop().toggleMaximizeWindow(),
  close: () => desktop().closeWindow(),
  isMaximized: () => desktop().isWindowMaximized(),
  setCompact: (compact: boolean) => desktop().setCompactWindow(compact),
  setAlwaysOnTop: (onTop: boolean) => desktop().setAlwaysOnTop(onTop)
};
