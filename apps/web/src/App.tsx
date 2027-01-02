import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { CLIPBOARD_CLEAR_AFTER_MS } from "@password-manager/shared";
import type { DesktopSettingsState, EntryIcon, LanguageSetting, LanguageState, VaultEntry, VaultEntrySummary, VaultEntryUpsertPayload, VaultMaintenanceOperation, VaultStatus } from "@password-manager/shared/types";
import {
  copyText, createEntry, deleteEntry, fetchEntries, fetchEntry, fetchVaultStatus, generatePassword, getDesktopSettings, settleDesktopLock, getLanguage, dragEntryField, changeLanguage, setEntryIcon, setEntryFavorite,
  recordEntryUse, openEntryUrl, lockVault, lockViewLocally, observeVaultStatus, quitApp, recordVaultActivity, setEntriesGroup, setupVault, unlockVault, unlockWithHello,
  updateEntry, windowControls,
  type DragField
} from "./lib/api";
import { LockScreen } from "./pages/LockScreen";
import { VaultDashboard, type CopyNotice } from "./pages/VaultDashboard";
import { CompactView } from "./pages/CompactView";
import { AppMenu } from "./components/AppMenu";
import { RecoveryKeyDialog, type RecoveryKeyPurpose } from "./components/RecoveryKeyDialog";
import { WindowsHelloDialog, type WindowsHelloPurpose } from "./components/WindowsHelloDialog";
import { SettingsDialog } from "./components/SettingsDialog";
import { VaultSessionChangedError } from "./lib/vault-client-session";
import { applyDesignMode, readDesignMode, saveDesignMode, type DesignMode } from "./lib/design-mode";
import { VaultMaintenance } from "./components/VaultMaintenance";
import { LockIcon } from "./components/Icons";
import { Tooltip } from "./components/Tooltip";
import { readSidebarCollapsed, saveSidebarCollapsed } from "./lib/layout-prefs";
import { loginIdOf, primarySecretOf } from "./lib/entry-list";
import { shortcutOf } from "./lib/shortcuts";
import { askDiscard, dismissConfirms } from "./lib/confirm";
import { errorText, setLanguage, t, useLanguage, type LiveText } from "./lib/i18n";
import type { Messages } from "./lib/i18n/ja";
import { ConfirmHost } from "./components/ConfirmDialog";

/** What a failed action shows: the error's own text, or else what failed. */
const failure = (error: unknown, what: (messages: Messages["app"]) => string): LiveText => () => errorText(error, what(t.app));

type UnlockVeil = { shell: DOMRect; mark: DOMRect };
const UNLOCK_VEIL_MS = 480;
/** A use is recorded at most once a minute per entry, so copying the ID and then the password writes once. */
const USE_RECORD_INTERVAL_MS = 60_000;

export function App() {
  // Every text below is read while rendering, so a change of language renders all of it again.
  useLanguage();
  const [languageState, setLanguageState] = useState<LanguageState | null>(null);
  const [maintenanceOpened, setMaintenanceOpened] = useState(false);
  const [maintenanceRequest, setMaintenanceRequest] = useState<VaultMaintenanceOperation | null>(null);
  const [vaultStatus, setVaultStatus] = useState<VaultStatus | null>(null);
  const [entries, setEntries] = useState<VaultEntrySummary[]>([]);
  const entryIcons = useMemo(() => Object.fromEntries(entries.flatMap((entry) => entry.icon ? [[entry.id, entry.icon]] : [])) as Record<string, EntryIcon>, [entries]);
  const [selectedEntry, setSelectedEntry] = useState<VaultEntry | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [isLoadingEntries, setIsLoadingEntries] = useState(false);
  const [isCreatingEntry, setIsCreatingEntry] = useState(false);
  const [isUpdatingEntry, setIsUpdatingEntry] = useState(false);
  const [isDeletingEntry, setIsDeletingEntry] = useState(false);
  const [isLoadingEntryDetail, setIsLoadingEntryDetail] = useState(false);
  const [isGeneratingPassword, setIsGeneratingPassword] = useState(false);
  const [errorSource, setErrorSource] = useState<{ text: LiveText; code?: unknown } | null>(null);
  const [lockNotice, setLockNotice] = useState<{ text: LiveText } | null>(null);
  const [copyNotice, setCopyNotice] = useState<CopyNotice | null>(null);
  const copyTimer = useRef<number | undefined>(undefined);
  const copyCount = useRef(0);
  const [unlockVeil, setUnlockVeil] = useState<UnlockVeil | null>(null);
  const [hasUnsavedChanges, setHasUnsavedChanges] = useState(false);
  const [isFormOpen, setIsFormOpen] = useState(false);
  const [isEditingEntry, setIsEditingEntry] = useState(false);
  const [isGroupedView, setIsGroupedView] = useState(false);
  const [designMode, setDesignMode] = useState<DesignMode>(readDesignMode);
  const [isSidebarCollapsed, setIsSidebarCollapsed] = useState(readSidebarCollapsed);
  // The compact layout and the topmost window last until the app closes; each start is normal.
  const [isCompact, setIsCompact] = useState(false);
  const [isAlwaysOnTop, setIsAlwaysOnTop] = useState(false);
  const [searchFocusRequest, setSearchFocusRequest] = useState(0);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [helloPurpose, setHelloPurpose] = useState<WindowsHelloPurpose | null>(null);
  const [isHelloAsking, setIsHelloAsking] = useState(false);
  const [recoveryKeyPurpose, setRecoveryKeyPurpose] = useState<RecoveryKeyPurpose | null>(null);
  // Whether the close button puts the window in the tray; the title bar names what it does.
  const [closeToTray, setCloseToTray] = useState(false);
  // Off until the settings say otherwise, so a failed read never offers the drag.
  const [dragPassword, setDragPassword] = useState(false);
  // Counts the returns from the tray; each one draws the page again once the state has been read.
  const [revealCount, setRevealCount] = useState(0);
  // Resolved once the page is drawn again after a return; the summons and the settings wait for it.
  const revealed = useRef<Promise<void>>(Promise.resolve());
  // Each trip to the tray counts here, so a return that finishes after the next trip changes nothing.
  const concealment = useRef(0);
  const pendingReveal = useRef<{ concealment: number; done: () => void } | null>(null);
  // The entry the compact view shows in full; its list highlights an entry without opening it.
  const [compactDetailId, setCompactDetailId] = useState<string | null>(null);
  // The vault refuses a second write while one runs, so the screen's writes wait for each other.
  const writeQueue = useRef<Promise<unknown>>(Promise.resolve());
  const lastUseRecord = useRef(new Map<string, number>());
  const statusRef = useRef<VaultStatus | null>(null);
  const maintenanceRequired = vaultStatus?.maintenance?.state !== undefined && vaultStatus.maintenance.state !== "ready";
  useEffect(() => { if (maintenanceRequired) setMaintenanceOpened(true); }, [maintenanceRequired]);
  const errorMessage = errorSource?.text() ?? "";
  const clearError = () => setErrorSource(null);
  const showError = (text: LiveText, code?: unknown) => setErrorSource({ text, code });
  const viewEpoch = useRef(0);
  const submission = useRef(0);
  const helloRequest = useRef(0);

  useEffect(() => observeVaultStatus((state) => {
    const previous = statusRef.current;
    statusRef.current = state;
    if (previous?.sessionId !== state.sessionId || previous.isUnlocked !== state.isUnlocked) {
      if (previous && !previous.isUnlocked && state.isUnlocked) showUnlockVeil();
      viewEpoch.current++;
      setEntries([]); setSelectedEntry(null); clearCopyNotice();
      setIsFormOpen(false); setIsEditingEntry(false); setHasUnsavedChanges(false);
      setIsLoadingEntries(false); setIsLoadingEntryDetail(false);
      setIsCreatingEntry(false); setIsUpdatingEntry(false); setIsDeletingEntry(false); setIsGeneratingPassword(false);
      clearError(); setSettingsOpen(false); setRecoveryKeyPurpose(null); setHelloPurpose(null); helloRequest.current++; setIsHelloAsking(false); lastUseRecord.current.clear(); dismissConfirms();
      // Windows Hello may open the vault while the master password is being checked; that check must not reach the next lock screen.
      if (state.isUnlocked) { submission.current++; setIsSubmitting(false); }
      const minutes = state.autoLockMinutes ?? previous?.autoLockMinutes;
      const idleMinutes = typeof minutes === "number" ? minutes : null;
      const reason = state.lockReason;
      const notice: LiveText | null = reason === "idle" ? () => t.app.idleLocked(idleMinutes)
        : reason === "clock-change" ? () => t.app.clockLocked
        : reason === "screen-lock" || reason === "screen-unlock" ? () => t.app.screenLocked
        : reason === "suspend" || reason === "resume" ? () => t.app.sleepLocked : null;
      setLockNotice(notice && { text: notice });
    }
    setVaultStatus(state);
  }), []);

  useEffect(() => {
    if (vaultStatus?.isUnlocked) { void refreshEntries(); }
  }, [vaultStatus?.sessionId, vaultStatus?.isUnlocked]);

  useEffect(() => {
    if (!vaultStatus?.isUnlocked) return;
    let timer: number | undefined;
    let lastSent = -Infinity;
    let pending = false;
    const sendActivity = () => {
      timer = undefined;
      if (!pending) return;
      pending = false;
      // Input just before the window went to the tray would otherwise count when it is hidden.
      if (document.documentElement.hasAttribute("data-concealed")) return;
      lastSent = performance.now();
      // Only a trusted input event schedules this call; polling never renews a session.
      void recordVaultActivity().catch(() => undefined);
    };
    // Where the pointer was at the last mousemove. A window that comes back from the tray or gets the
    // focus gets a mousemove from a pointer at rest, whose movement counts from wherever the pointer was
    // before, so the first one afterwards only marks where the pointer is.
    let pointer: { x: number; y: number } | null = null;
    const forgetPointer = () => { pointer = null; };
    const activity = (event: Event) => {
      if (!event.isTrusted) return;
      // A pointer passing over a window kept on top, or a wheel turned over it, is not someone using the app.
      if ((event.type === "mousemove" || event.type === "wheel") && !document.hasFocus()) return;
      // Nothing done to a page still hidden (data-concealed) is someone's use of it.
      if (document.documentElement.hasAttribute("data-concealed")) return;
      if (event.type === "mousemove") {
        const { screenX: x, screenY: y } = event as MouseEvent;
        const moved = pointer !== null && (pointer.x !== x || pointer.y !== y);
        pointer = { x, y };
        if (!moved) return;
      }
      pending = true;
      if (timer === undefined) timer = window.setTimeout(sendActivity, Math.max(0, 1000 - (performance.now() - lastSent)));
    };
    const events = ["pointerdown", "keydown", "mousemove", "wheel"];
    for (const event of events) window.addEventListener(event, activity, { capture: true, passive: true });
    const resets = ["focus", "blur", "cipher-vault-concealed", "cipher-vault-shown"];
    for (const event of resets) window.addEventListener(event, forgetPointer);
    return () => {
      if (timer !== undefined) window.clearTimeout(timer);
      for (const event of events) window.removeEventListener(event, activity, true);
      for (const event of resets) window.removeEventListener(event, forgetPointer);
    };
  }, [vaultStatus?.sessionId, vaultStatus?.isUnlocked]);

  function isCurrent(epoch: number) {
    return epoch === viewEpoch.current && statusRef.current?.isUnlocked === true;
  }

  // A write still waiting when the vault locks is dropped, so it never lands in the next session.
  function serialWrite<T>(task: () => Promise<T>): Promise<T> {
    const epoch = viewEpoch.current;
    const run = () => isCurrent(epoch) ? task() : Promise.reject(new VaultSessionChangedError());
    const result = writeQueue.current.then(run, run);
    writeQueue.current = result.catch(() => undefined);
    return result;
  }

  function replaceSummary(summary: VaultEntrySummary) {
    setEntries((current) => current.map((entry) => entry.id === summary.id ? summary : entry));
  }

  /** False when the list could not be read, which is then the message on the screen. */
  async function refreshEntries(): Promise<boolean> {
    const epoch = viewEpoch.current;
    if (!isCurrent(epoch)) return false;
    setIsLoadingEntries(true);
    try {
      const response = await fetchEntries();
      if (!isCurrent(epoch)) return false;
      setEntries(response.items);
      setSelectedEntry((current) => current && response.items.some((entry) => entry.id === current.id) ? current : null);
      return true;
    } catch (error) {
      if (isCurrent(epoch)) showError(failure(error, (m) => m.listFailed));
      return false;
    } finally {
      if (isCurrent(epoch)) setIsLoadingEntries(false);
    }
  }

  async function handleSetEntryIcon(id: string, icon: EntryIcon | null) {
    const epoch = viewEpoch.current;
    const summary = await serialWrite(() => setEntryIcon(id, icon));
    if (!isCurrent(epoch)) throw new VaultSessionChangedError();
    // Only the list changes, and the screen takes the icon from there. A new object for the open item would
    // start its form over and drop what was typed.
    replaceSummary(summary);
  }

  // Only the list changes here too: the open item, and a form on it, stay as they are.
  async function handleSetEntryFavorite(id: string, favorite: boolean) {
    const epoch = viewEpoch.current;
    clearError();
    try {
      const summary = await serialWrite(() => setEntryFavorite(id, favorite));
      if (isCurrent(epoch)) replaceSummary(summary);
    } catch (error) {
      if (isCurrent(epoch)) showError(failure(error, (m) => m.favoriteFailed));
    }
  }

  /** Copying a value or opening the URL counts as using the entry; opening its details does not. */
  function recordUse(id: string) {
    const epoch = viewEpoch.current;
    const now = Date.now();
    if (now - (lastUseRecord.current.get(id) ?? -Infinity) < USE_RECORD_INTERVAL_MS) return;
    lastUseRecord.current.set(id, now);
    // The order of recent use is a convenience, so a failure to record it is not shown.
    void serialWrite(() => recordEntryUse(id)).then((summary) => { if (isCurrent(epoch)) replaceSummary(summary); },
      () => { lastUseRecord.current.delete(id); });
  }

  async function handleOpenUrl(id: string) {
    const epoch = viewEpoch.current;
    clearError();
    try {
      await openEntryUrl(id);
      if (!isCurrent(epoch)) return;
      showNotice(() => t.app.urlOpened);
      recordUse(id);
    } catch (error) {
      if (isCurrent(epoch)) showError(failure(error, (m) => m.urlFailed));
    }
  }

  async function handleVaultSubmit(masterPassword: string) {
    const request = ++submission.current;
    setIsSubmitting(true); clearError(); setLockNotice(null);
    try {
      if (statusRef.current?.isConfigured) await unlockVault({ masterPassword });
      else await setupVault({ masterPassword });
    } catch (error) {
      if (request === submission.current) showError(failure(error, (m) => m.openFailed), (error as { code?: unknown } | null)?.code);
    } finally {
      if (request === submission.current) setIsSubmitting(false);
    }
  }

  async function handleHello() {
    setIsHelloAsking(true); clearError(); setLockNotice(null);
    // A lock the desktop still owes starts a new session, which would end the request below before it began.
    try { await settleDesktopLock(); }
    catch (error) { setIsHelloAsking(false); showError(failure(error, (m) => m.openFailed)); return; }
    // A lock, or an unlock with the master password, ends this request: its answer is then for an earlier lock screen.
    const request = ++helloRequest.current;
    setIsHelloAsking(true);
    try { await unlockWithHello(); }
    catch (error) {
      if (request === helloRequest.current && !(error instanceof VaultSessionChangedError)) showError(failure(error, (m) => m.openFailed));
    } finally {
      if (request === helloRequest.current) setIsHelloAsking(false);
    }
  }

  async function handleLockVault() {
    if (hasUnsavedChanges && !await askDiscard("lock")) return;
    try { await lockVault(); }
    catch (error) {
      if (statusRef.current?.isUnlocked) showError(failure(error, (m) => m.lockFailed));
    }
  }

  async function handleCreateEntry(payload: VaultEntryUpsertPayload) {
    const epoch = viewEpoch.current;
    setIsCreatingEntry(true); clearError();
    try {
      const created = await serialWrite(() => createEntry(payload));
      if (!isCurrent(epoch)) throw new VaultSessionChangedError();
      setSelectedEntry(created); setIsEditingEntry(false); setHasUnsavedChanges(false);
      await refreshEntries();
      if (!isCurrent(epoch)) throw new VaultSessionChangedError();
    } catch (error) {
      if (isCurrent(epoch)) showError(failure(error, (m) => m.saveFailed));
      throw error;
    } finally { if (isCurrent(epoch)) setIsCreatingEntry(false); }
  }

  async function handleSelectEntry(id: string) {
    const epoch = viewEpoch.current;
    setIsLoadingEntryDetail(true); clearError();
    try {
      const entry = await fetchEntry(id);
      if (!isCurrent(epoch)) return;
      setSelectedEntry(entry); setIsFormOpen(false); setIsEditingEntry(false); setHasUnsavedChanges(false);
    } catch (error) {
      if (isCurrent(epoch)) showError(failure(error, (m) => m.itemFailed));
    } finally { if (isCurrent(epoch)) setIsLoadingEntryDetail(false); }
  }

  async function handleUpdateEntry(id: string, payload: VaultEntryUpsertPayload) {
    const epoch = viewEpoch.current;
    setIsUpdatingEntry(true); clearError();
    try {
      const updated = await serialWrite(() => updateEntry(id, payload));
      if (!isCurrent(epoch)) throw new VaultSessionChangedError();
      setSelectedEntry(updated); setIsEditingEntry(false); setHasUnsavedChanges(false);
      await refreshEntries();
      if (!isCurrent(epoch)) throw new VaultSessionChangedError();
    } catch (error) {
      if (isCurrent(epoch)) showError(failure(error, (m) => m.saveFailed));
      throw error;
    } finally { if (isCurrent(epoch)) setIsUpdatingEntry(false); }
  }

  async function handleDeleteEntry(id: string) {
    const epoch = viewEpoch.current;
    setIsDeletingEntry(true); clearError();
    try {
      await serialWrite(() => deleteEntry(id));
      if (!isCurrent(epoch)) throw new VaultSessionChangedError();
      // Deleting another item from the list leaves the open one as it is.
      if (selectedEntry?.id === id) { setSelectedEntry(null); setIsEditingEntry(false); setHasUnsavedChanges(false); }
      await refreshEntries();
      if (!isCurrent(epoch)) throw new VaultSessionChangedError();
    } catch (error) {
      if (isCurrent(epoch)) showError(failure(error, (m) => m.deleteFailed));
      throw error;
    } finally { if (isCurrent(epoch)) setIsDeletingEntry(false); }
  }

  async function handleSetEntriesGroup(ids: string[], group: string | null) {
    const epoch = viewEpoch.current;
    const openId = selectedEntry && ids.includes(selectedEntry.id) ? selectedEntry.id : null;
    // The list and the open item are re-read after a failure too, because a v2 change can stop part way.
    const reload = async () => {
      const listed = await refreshEntries();
      if (!openId || !isCurrent(epoch)) return listed;
      const entry = await fetchEntry(openId);
      if (isCurrent(epoch)) setSelectedEntry(entry);
      return listed;
    };
    setIsUpdatingEntry(true); clearError();
    // A form left open on this item would save its old group over the new one.
    if (openId) { setIsEditingEntry(false); setHasUnsavedChanges(false); }
    try {
      const { updatedCount } = await serialWrite(() => setEntriesGroup({ ids, group }));
      if (!isCurrent(epoch)) throw new VaultSessionChangedError();
      const listed = await reload();
      if (!isCurrent(epoch)) throw new VaultSessionChangedError();
      // A list that could not be read again is what the user has to know, so its error stays.
      if (listed) showNotice(() => group === null ? t.app.removedFromGroup : t.app.addedToGroup(group, updatedCount), group === null || updatedCount ? "done" : "info");
    } catch (error) {
      if (isCurrent(epoch)) {
        showError(failure(error, (m) => m.groupFailed));
        await reload().catch(() => undefined);
      }
      throw error;
    } finally { if (isCurrent(epoch)) setIsUpdatingEntry(false); }
  }

  async function handleGeneratePassword() {
    const epoch = viewEpoch.current;
    setIsGeneratingPassword(true); clearError();
    try {
      const result = await generatePassword({ length: 20, includeUppercase: true, includeLowercase: true, includeNumbers: true, includeSymbols: true });
      if (!isCurrent(epoch)) throw new VaultSessionChangedError();
      return result.password;
    } catch (error) {
      if (isCurrent(epoch)) showError(failure(error, (m) => m.generateFailed));
      throw error;
    } finally { if (isCurrent(epoch)) setIsGeneratingPassword(false); }
  }

  // Covers the lock screen's spot while its key icon opens and fades. Only positions are kept, never any field content.
  function showUnlockVeil() {
    const shell = document.querySelector(".lock-shell")?.getBoundingClientRect();
    const mark = document.querySelector(".lock-mark")?.getBoundingClientRect();
    if (!shell || !mark || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    setUnlockVeil({ shell, mark });
    window.setTimeout(() => setUnlockVeil(null), UNLOCK_VEIL_MS);
  }

  function clearCopyNotice() {
    window.clearTimeout(copyTimer.current);
    setCopyNotice(null);
  }

  /** "info" is for what was not done, and why; only what was done carries the check. */
  function showNotice(text: LiveText, tone: CopyNotice["tone"] = "done") {
    // An error left from an earlier action would hide the notice.
    clearError();
    window.clearTimeout(copyTimer.current);
    setCopyNotice({ id: ++copyCount.current, text, clearsInMs: null, tone });
    copyTimer.current = window.setTimeout(() => setCopyNotice(null), 3000);
  }

  async function handleCopyToClipboard(value: string, label: string, entryId?: string) {
    const epoch = viewEpoch.current;
    clearError();
    try {
      await copyText(value);
      if (!isCurrent(epoch)) return;
      if (entryId) recordUse(entryId);
      // The desktop app clears the clipboard, so its notice stays and counts down until then.
      const clearsInMs = window.passwordManager ? CLIPBOARD_CLEAR_AFTER_MS : null;
      window.clearTimeout(copyTimer.current);
      setCopyNotice({
        id: ++copyCount.current,
        text: () => t.app.copied(label, clearsInMs ? clearsInMs / 1000 : null),
        clearsInMs,
        tone: "done"
      });
      copyTimer.current = window.setTimeout(() => { if (isCurrent(epoch)) setCopyNotice(null); }, clearsInMs ?? 2000);
    } catch (error) {
      if (isCurrent(epoch)) showError(failure(error, (m) => m.copyFailed));
      throw error;
    }
  }

  /** Windows runs the drag, so this returns once it is over. It does not count as a use. */
  async function handleDragField(id: string, field: DragField) {
    const epoch = viewEpoch.current;
    clearError();
    try { await dragEntryField(id, field); }
    catch (error) { if (isCurrent(epoch)) showError(failure(error, (m) => m.dragFailed)); }
  }

  function handleDesignModeChange(mode: DesignMode) {
    setDesignMode(mode);
    applyDesignMode(mode);
    return saveDesignMode(mode);
  }

  function handleSidebarCollapsedChange(collapsed: boolean) {
    setIsSidebarCollapsed(collapsed);
    saveSidebarCollapsed(collapsed);
  }

  /** The window changes first, so a refused change leaves the screen as it was. */
  async function handleCompactChange(compact: boolean) {
    if (compact === isCompact) return true;
    if (compact && (isFormOpen || isEditingEntry)) {
      const epoch = viewEpoch.current;
      if (hasUnsavedChanges && (!await askDiscard("compact") || !isCurrent(epoch))) return false;
      setIsFormOpen(false); setIsEditingEntry(false); setHasUnsavedChanges(false);
    }
    try { await windowControls.setCompact(compact); }
    catch (error) {
      showError(failure(error, (m) => m.viewFailed));
      return false;
    }
    setIsCompact(compact);
    return true;
  }

  async function handleAlwaysOnTopChange(onTop: boolean) {
    try {
      await windowControls.setAlwaysOnTop(onTop);
      setIsAlwaysOnTop(onTop);
    } catch (error) {
      showError(failure(error, (m) => m.topFailed));
    }
  }

  // Making and editing entries happen in the normal layout, so the compact one steps aside first.
  async function handleOpenCreateForm() {
    if (isFormOpen || isCreatingEntry || isUpdatingEntry || isDeletingEntry || isLoadingEntryDetail) return;
    const epoch = viewEpoch.current;
    if (hasUnsavedChanges && (!await askDiscard("create") || !isCurrent(epoch))) return;
    if (!await handleCompactChange(false)) return;
    setHasUnsavedChanges(false);
    setIsEditingEntry(false);
    setIsFormOpen(true);
  }

  async function handleEditEntry() {
    if (!selectedEntry || isFormOpen || isCreatingEntry || isUpdatingEntry || isDeletingEntry || isLoadingEntryDetail || isGeneratingPassword) return;
    if (!await handleCompactChange(false)) return;
    setIsEditingEntry(true);
  }

  /** The open entry for the item menu and the shortcuts, or why they cannot use it now. */
  function selectedForAction(): { entry: VaultEntry } | { refused: LiveText } {
    if (!statusRef.current?.isUnlocked) return { refused: () => t.app.refusedLocked };
    if (!selectedEntry) return { refused: () => t.app.refusedNothing };
    if (isFormOpen || isEditingEntry) return { refused: () => t.app.refusedEditing };
    if (isCompact && compactDetailId !== selectedEntry.id) return { refused: () => t.app.refusedClosed };
    if (isLoadingEntryDetail || isCreatingEntry || isUpdatingEntry || isDeletingEntry) return { refused: () => t.app.refusedBusy };
    return { entry: selectedEntry };
  }
  function copySelectedLoginId() {
    const selected = selectedForAction();
    if ("refused" in selected) { showNotice(selected.refused, "info"); return; }
    const loginId = loginIdOf(selected.entry);
    if (!loginId) { showNotice(() => t.app.noValue(t.labels.loginId), "info"); return; }
    void handleCopyToClipboard(loginId, t.app.valueOf(selected.entry.serviceName, t.labels.loginId), selected.entry.id).catch(() => undefined);
  }
  function copySelectedSecret() {
    const selected = selectedForAction();
    if ("refused" in selected) { showNotice(selected.refused, "info"); return; }
    const secret = primarySecretOf(selected.entry);
    if (!secret.value) { showNotice(() => t.app.noValue(secret.label), "info"); return; }
    void handleCopyToClipboard(secret.value, t.app.valueOf(selected.entry.serviceName, secret.label), selected.entry.id).catch(() => undefined);
  }
  function openSelectedUrl() {
    const selected = selectedForAction();
    if ("refused" in selected) { showNotice(selected.refused, "info"); return; }
    void handleOpenUrl(selected.entry.id);
  }
  const selectedSummary = selectedEntry ? entries.find((entry) => entry.id === selectedEntry.id) : undefined;

  // A shortcut waits while a dialog, a menu or the icon picker is open: those keep the keyboard.
  // Ctrl+Shift+M only changes the window, so it works on the lock screen too.
  const shortcut = useRef<(event: KeyboardEvent) => void>(() => undefined);
  shortcut.current = (event) => {
    const name = shortcutOf(event);
    if (!name || event.isComposing) return;
    event.preventDefault();
    if (event.repeat || document.querySelector("dialog[open], .app-menu-popup, .icon-picker")) return;
    if (name === "compact") { void handleCompactChange(!isCompact); return; }
    if (!statusRef.current?.isUnlocked || maintenanceRequired) return;
    if (name === "search") setSearchFocusRequest((count) => count + 1);
    else if (name === "new") void handleOpenCreateForm();
    else if (name === "lock") void handleLockVault();
    else if (name === "copyLoginId") copySelectedLoginId();
    else if (name === "copySecret") copySelectedSecret();
    else openSelectedUrl();
  };
  useEffect(() => {
    const listener = (event: KeyboardEvent) => shortcut.current(event);
    // What is concealed on the way back from the tray takes no keys: its item is not on the screen, and
    // the vault may have been locked meanwhile. Locking stays open, and so does Alt+F4.
    const refuseConcealed = (event: KeyboardEvent) => {
      if (!document.documentElement.hasAttribute("data-concealed")) return;
      if (shortcutOf(event) === "lock" || event.key === "Alt" || (event.altKey && event.code === "F4")) return;
      event.preventDefault();
      event.stopImmediatePropagation();
    };
    const keys = ["keydown", "keyup"] as const;
    for (const key of keys) window.addEventListener(key, refuseConcealed, true);
    window.addEventListener("keydown", listener);
    return () => {
      for (const key of keys) window.removeEventListener(key, refuseConcealed, true);
      window.removeEventListener("keydown", listener);
    };
  }, []);

  // The system-wide shortcut (apps/desktop/src/global_hotkey.rs) has already brought the window forward.
  // It never reveals or copies anything: locked, it waits on the lock screen; open, it goes to the
  // search, in the compact layout when chosen. A form, dialog or menu in use is left as it was.
  const summon = useRef<(compact: boolean) => void>(() => undefined);
  summon.current = (compact) => {
    if (!statusRef.current?.isUnlocked) {
      document.querySelector<HTMLInputElement>('.lock-panel input[name="master"]')?.focus();
      return;
    }
    if (maintenanceRequired || isFormOpen || isEditingEntry || document.querySelector("dialog[open], .app-menu-popup, .icon-picker")) return;
    const epoch = viewEpoch.current;
    void (async () => {
      if (compact && !isCompact && !await handleCompactChange(true)) return;
      // The compact view ignores a request made before it was drawn, so this waits for it.
      await new Promise((resolve) => requestAnimationFrame(() => setTimeout(resolve, 0)));
      // Locked, or a form or dialog opened meanwhile: that screen keeps the focus.
      if (!isCurrent(epoch) || document.querySelector("dialog[open], .app-menu-popup, .icon-picker, .entry-editor--editing")) return;
      setSearchFocusRequest((count) => count + 1);
    })();
  };
  useEffect(() => {
    // The page may still be hidden until the state has been read after a return from the tray.
    const listener = (event: Event) => {
      const compact = (event as CustomEvent<{ compact?: unknown }>).detail?.compact === true;
      void revealed.current.then(() => summon.current(compact));
    };
    window.addEventListener("cipher-vault-summon", listener);
    return () => window.removeEventListener("cipher-vault-summon", listener);
  }, []);

  // Going to the tray hides the page at once (data-concealed, set by apps/desktop/src/main.rs), so an
  // entry is never the first thing drawn on the way back. Back from the tray, the page reads the
  // vault's state first: a lock that happened meanwhile, or one due now, replaces the entry with the
  // lock screen before the page is drawn again. Reading the state is not activity.
  useEffect(() => {
    const concealed = () => { concealment.current++; };
    const shown = () => {
      const trip = concealment.current;
      // A return still reading is replaced; whatever waited for it goes on.
      pendingReveal.current?.done();
      let done = () => undefined as void;
      revealed.current = new Promise<void>((resolve) => { done = resolve; });
      const reveal = { concealment: trip, done };
      pendingReveal.current = reveal;
      void (async () => {
        try { await fetchVaultStatus(); }
        catch (error) { if (!(error instanceof VaultSessionChangedError)) lockViewLocally(); }
        if (pendingReveal.current === reveal) setRevealCount((count) => count + 1);
      })();
    };
    window.addEventListener("cipher-vault-concealed", concealed);
    window.addEventListener("cipher-vault-shown", shown);
    return () => {
      window.removeEventListener("cipher-vault-concealed", concealed);
      window.removeEventListener("cipher-vault-shown", shown);
    };
  }, []);
  // After React has put the read state on the page and before it is painted. A return that the
  // window has gone back to the tray since stays concealed.
  useLayoutEffect(() => {
    const reveal = pendingReveal.current;
    if (!revealCount || !reveal) return;
    pendingReveal.current = null;
    if (reveal.concealment === concealment.current) document.documentElement.removeAttribute("data-concealed");
    reveal.done();
  }, [revealCount]);

  // The tray's settings item. The settings open only while the vault is open, as from the tools menu, so the
  // lock screen stays in front of them; the desktop has already shown the window.
  const openSettingsFromTray = useRef<() => void>(() => undefined);
  openSettingsFromTray.current = () => {
    if (!statusRef.current?.isUnlocked || maintenanceRequired || document.querySelector("dialog[open], .app-menu-popup, .icon-picker")) return;
    if (hasUnsavedChanges || isCreatingEntry || isUpdatingEntry || isDeletingEntry) { showNotice(() => t.app.settingsWhileEditing, "info"); return; }
    setSettingsOpen(true);
  };
  useEffect(() => {
    const listener = () => { void revealed.current.then(() => openSettingsFromTray.current()); };
    window.addEventListener("cipher-vault-open-settings", listener);
    return () => window.removeEventListener("cipher-vault-open-settings", listener);
  }, []);

  useEffect(() => {
    void getDesktopSettings().then(showDesktopSettings, () => undefined);
    void getLanguage().then((state) => { setLanguageState(state); setLanguage(state.language); }, () => undefined);
  }, []);
  function showDesktopSettings(settings: DesktopSettingsState) {
    setCloseToTray(settings.closeToTray);
    setDragPassword(settings.dragPassword);
  }

  async function handleLanguageChange(setting: LanguageSetting) {
    const state = await changeLanguage(setting);
    setLanguageState(state);
    setLanguage(state.language);
  }

  /** Quitting from the tools menu works even with the tray on; only unsaved input is asked about. */
  async function handleQuit() {
    if (hasUnsavedChanges && !await askDiscard("quit")) return;
    try { await quitApp(); }
    catch (error) { showError(failure(error, (m) => m.quitFailed)); }
  }

  async function handleOpenMaintenance(operation: VaultMaintenanceOperation) {
    if (!statusRef.current?.isUnlocked || isCreatingEntry || isUpdatingEntry || isDeletingEntry || isLoadingEntryDetail || isGeneratingPassword) return;
    const epoch = viewEpoch.current;
    if (hasUnsavedChanges && (!await askDiscard("proceed") || !isCurrent(epoch))) return;
    setHasUnsavedChanges(false); setIsFormOpen(false); setIsEditingEntry(false);
    setMaintenanceRequest(operation);
    setMaintenanceOpened(true);
  }

  const menu = <AppMenu key={`menu-${vaultStatus?.sessionId ?? "initial"}`}
    isUnlocked={vaultStatus?.isUnlocked ?? false}
    isBusy={isSubmitting || isCreatingEntry || isUpdatingEntry || isDeletingEntry}
    isLoading={isLoadingEntries || isLoadingEntryDetail || isGeneratingPassword}
    hasUnsavedChanges={hasUnsavedChanges}
    entryCount={entries.length}
    selectedEntry={selectedEntry}
    selectedFavorite={Boolean(selectedSummary?.favorite)}
    isFormOpen={isFormOpen}
    isEditingEntry={isEditingEntry}
    isGroupedView={isGroupedView}
    onRefresh={async () => { await refreshEntries(); }}
    onLock={handleLockVault}
    onNewEntry={() => { void handleOpenCreateForm(); }}
    onEditEntry={() => { void handleEditEntry(); }}
    onGroupedViewChange={setIsGroupedView}
    isSidebarCollapsed={isSidebarCollapsed}
    onSidebarCollapsedChange={handleSidebarCollapsedChange}
    designMode={designMode}
    onDesignModeChange={handleDesignModeChange}
    onSelectEntry={handleSelectEntry}
    onCopyLoginId={copySelectedLoginId}
    onCopySecret={copySelectedSecret}
    onOpenUrl={openSelectedUrl}
    onToggleFavorite={() => { if (selectedSummary) void handleSetEntryFavorite(selectedSummary.id, !selectedSummary.favorite); }}
    isCompact={isCompact}
    onCompactChange={(compact) => { void handleCompactChange(compact); }}
    isAlwaysOnTop={isAlwaysOnTop}
    onAlwaysOnTopChange={(onTop) => { void handleAlwaysOnTopChange(onTop); }}
    languageSetting={languageState?.setting ?? null}
    onLanguageChange={(setting) => { void (vaultStatus?.isUnlocked ? serialWrite(() => handleLanguageChange(setting)) : handleLanguageChange(setting)).catch((error) => showError(failure(error, (m) => m.languageFailed))); }}
    onOpenSettings={() => setSettingsOpen(true)}
    onMaintenance={handleOpenMaintenance}
    closeToTray={closeToTray}
    onQuit={handleQuit}
  />;

  if (vaultStatus === null) {
    return (
      <main className="app-shell">
        {menu}
        <Tooltip />
        <div className="status-shell">
          <p role="status">{t.common.loading}</p>
          {errorMessage ? <p className="form-error">{errorMessage}</p> : null}
        </div>
      </main>
    );
  }

  return (
    <main className={`app-shell${isCompact ? " app-shell--compact" : ""}`}>
      {menu}
      <Tooltip />
      {maintenanceRequired ? <div className="status-shell"><p role="status">{t.app.reviewing}</p></div> : vaultStatus.isUnlocked && isCompact ? (
        <CompactView key={`compact-${vaultStatus.sessionId}`}
          entries={entries}
          entryIcons={entryIcons}
          selectedEntry={selectedEntry}
          isLoading={isLoadingEntries}
          isLoadingDetail={isLoadingEntryDetail}
          busy={isCreatingEntry || isUpdatingEntry || isDeletingEntry}
          errorMessage={errorMessage}
          copyNotice={copyNotice}
          isAlwaysOnTop={isAlwaysOnTop}
          onAlwaysOnTopChange={(onTop) => { void handleAlwaysOnTopChange(onTop); }}
          onExitCompact={() => { void handleCompactChange(false); }}
          onSelectEntry={handleSelectEntry}
          onCopyToClipboard={handleCopyToClipboard}
          onOpenUrl={(id) => { void handleOpenUrl(id); }}
          onSetEntryFavorite={(id, favorite) => { void handleSetEntryFavorite(id, favorite); }}
          onDirtyChange={setHasUnsavedChanges}
          onDetailChange={setCompactDetailId}
          onDragField={handleDragField} canDragPassword={dragPassword}
          onDragTooSoon={() => showNotice(() => t.editor.dragTooSoon, "info")}
          searchFocusRequest={searchFocusRequest}
        />
      ) : vaultStatus.isUnlocked ? (
        <VaultDashboard key={`vault-${vaultStatus.sessionId}`}
          hasUnsavedChanges={hasUnsavedChanges}
          isFormOpen={isFormOpen}
          onFormOpenChange={setIsFormOpen}
          isEditingEntry={isEditingEntry}
          onEditingChange={setIsEditingEntry}
          onEditEntry={() => { void handleEditEntry(); }}
          isGroupedView={isGroupedView}
          onGroupedViewChange={setIsGroupedView}
          isSidebarCollapsed={isSidebarCollapsed}
          onSidebarCollapsedChange={handleSidebarCollapsedChange}
          onDirtyChange={setHasUnsavedChanges}
          entryIcons={entryIcons}
          onSetEntryIcon={handleSetEntryIcon}
          entries={entries}
          isLoading={isLoadingEntries}
          isCreating={isCreatingEntry}
          isUpdating={isUpdatingEntry}
          isDeleting={isDeletingEntry}
          isLoadingDetail={isLoadingEntryDetail}
          isGeneratingPassword={isGeneratingPassword}
          selectedEntry={selectedEntry}
          errorMessage={errorMessage}
          copyNotice={copyNotice}
          onCreateEntry={handleCreateEntry}
          onSelectEntry={handleSelectEntry}
          onCloseEntry={() => { setSelectedEntry(null); setIsEditingEntry(false); setHasUnsavedChanges(false); }}
          onUpdateEntry={handleUpdateEntry}
          onDeleteEntry={handleDeleteEntry}
          onSetEntriesGroup={handleSetEntriesGroup}
          onGeneratePassword={handleGeneratePassword}
          onCopyToClipboard={handleCopyToClipboard}
          onSetEntryFavorite={(id, favorite) => { void handleSetEntryFavorite(id, favorite); }}
          onOpenUrl={(id) => { void handleOpenUrl(id); }}
          onDragField={handleDragField} canDragPassword={dragPassword}
          onDragTooSoon={() => showNotice(() => t.editor.dragTooSoon, "info")}
          searchFocusRequest={searchFocusRequest}
        />
      ) : (
        // Locking a locked vault starts a new session too, and leaves nothing that was typed.
        <LockScreen
          key={vaultStatus.sessionId}
          onDirtyChange={setHasUnsavedChanges}
          isConfigured={vaultStatus.isConfigured}
          legacyVaultFound={vaultStatus.legacyVaultFound}
          recoveryKey={vaultStatus.recoveryKey}
          hello={vaultStatus.windowsHello}
          isHelloAsking={isHelloAsking}
          onHello={handleHello}
          isSubmitting={isSubmitting}
          errorMessage={errorMessage}
          passwordRefused={errorSource?.code === "wrongMasterPassword" || errorSource?.code === "masterPasswordTooShort"}
          notice={lockNotice?.text()}
          onSubmit={handleVaultSubmit}
        />
      )}
      <SettingsDialog open={settingsOpen} autoLockMinutes={vaultStatus.autoLockMinutes} onClose={() => setSettingsOpen(false)} onWrite={serialWrite}
        onLateFailure={(cause) => { if (statusRef.current?.isUnlocked && !(cause instanceof VaultSessionChangedError)) showError(failure(cause, (m) => m.settingsFailed)); }}
        onDesktopSettings={showDesktopSettings} language={languageState} onLanguageChange={handleLanguageChange} designMode={designMode} onDesignModeChange={handleDesignModeChange}
        recoveryKey={vaultStatus.recoveryKey} onRecoveryKey={setRecoveryKeyPurpose}
        hello={vaultStatus.windowsHello} onHello={setHelloPurpose} />
      {/* After the settings, so it lies over them. It is gone, with the key it shows, as soon as the vault locks. */}
      {vaultStatus.isUnlocked && recoveryKeyPurpose && <RecoveryKeyDialog key={vaultStatus.sessionId} purpose={recoveryKeyPurpose}
        onClose={() => setRecoveryKeyPurpose(null)} />}
      {vaultStatus.isUnlocked && helloPurpose && vaultStatus.windowsHello && <WindowsHelloDialog key={`hello-${vaultStatus.sessionId}`} purpose={helloPurpose}
        hello={vaultStatus.windowsHello} onClose={() => setHelloPurpose(null)} />}
      <ConfirmHost />
      <VaultMaintenance status={vaultStatus} requested={maintenanceRequest} opened={maintenanceOpened || maintenanceRequired} onClose={() => setMaintenanceOpened(false)} />
      {unlockVeil && <div className="unlock-veil" aria-hidden="true"
        style={{ top: unlockVeil.shell.top, left: unlockVeil.shell.left, width: unlockVeil.shell.width, height: unlockVeil.shell.height }}>
        <div className="lock-mark" style={{ top: unlockVeil.mark.top - unlockVeil.shell.top, left: unlockVeil.mark.left - unlockVeil.shell.left }}><LockIcon /></div>
      </div>}
    </main>
  );
}
