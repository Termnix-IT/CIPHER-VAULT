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

async function readStatus() {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      desktop().fetchVaultStatus(),
      new Promise<never>((_resolve, reject) => { timer = setTimeout(() => reject(new AppError("statusUnavailable")), 5000); })
    ]);
  } finally { clearTimeout(timer); }
}

export function fetchVaultStatus() { return session.readStatus(readStatus); }

/** Shows the lock screen without asking the desktop, for when the state cannot be read. */
export function lockViewLocally() { session.lockLocally(); }

export function runVaultMaintenance(payload: VaultMaintenancePayload) {
  return session.maintain((id) => desktop().runVaultMaintenance(payload, id), readStatus);
}

export async function cancelVaultMaintenance(sourceSessionId: string) {
  const state = await fetchVaultStatus();
  if (state.sessionId !== sourceSessionId && state.maintenance?.sourceSessionId !== sourceSessionId) return { state, requested: false };
  return { state: await session.change(() => desktop().lockVault(state.sessionId)), requested: true };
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
    if (!alive || (!announced && document.visibilityState === "hidden")) return;
    // One read at a time, so an older answer never lands after a newer one.
    if (reading) { again ||= announced; return; }
    reading = true;
    try { await fetchVaultStatus(); }
    catch (error) { if (alive && !(error instanceof VaultSessionChangedError)) session.lockLocally(); }
    finally { reading = false; }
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
export function unlockVault(payload: VaultUnlockPayload) {
  return session.change((id) => desktop().unlockVault(payload, id));
}
/** Asks Windows Hello. The master password can open the vault meanwhile, and this is then given up. */
export function unlockWithHello() {
  return session.change((id) => desktop().unlockWithHello(id));
}
/** Sets a new master password with the recovery key. The vault stays locked. */
export function recoverVault(payload: VaultRecoverPayload) {
  return session.change((id) => desktop().recoverVault(payload, id));
}
export function lockVault() {
  const id = session.requireSessionId();
  session.lockLocally();
  return session.change(() => desktop().lockVault(id));
}

function run<T>(action: (sessionId: string) => Promise<T>) { return session.run(action, readStatus); }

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
/** Returns once the drag is over, with whether another window took the password. */
export function dragEntryPassword(entryId: string) {
  return run((id) => desktop().dragEntryPassword(entryId, id));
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
