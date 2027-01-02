// The screen API (window.passwordManager) that the Electron preload script used to provide.
// The arguments keep the preload's order and reach the commands by name.
(() => {
  const isWellFormed = (value) => {
    if (typeof value === "string") return value.isWellFormed();
    if (Array.isArray(value)) return value.every(isWellFormed);
    if (value === null || typeof value !== "object") return true;
    return Object.entries(value).every(([key, item]) => key.isWellFormed() && isWellFormed(item));
  };
  const commandError = (rejection) => {
    const details = rejection !== null && typeof rejection === "object" && typeof rejection.code === "string"
      ? rejection
      : { code: "operationFailed" };
    const { code, params, status } = details;
    return Object.assign(new Error(code), { code, params, status });
  };
  const call = async (command, args) => {
    // Tauri's IPC drops a request it cannot decode without answering, which would leave the screen waiting.
    if (!isWellFormed(args)) throw commandError({ code: "malformedText" });
    try {
      return await window.__TAURI_INTERNALS__.invoke(command, args);
    } catch (error) {
      throw commandError(error);
    }
  };
  // The screen polls the vault status every second while it is shown. The desktop also announces each
  // lock and unlock (main.rs, report_state), so a window in the tray, which does not poll, still drops
  // what it showed as soon as the vault locks. The screen reads the status itself on each announcement.
  const watchVaultState = (listener) => {
    const announced = () => listener();
    window.addEventListener("cipher-vault-state", announced);
    return () => window.removeEventListener("cipher-vault-state", announced);
  };
  // The update state is polled here, and passed on only when it changes. A hidden window skips it.
  const watchUpdates = (listener) => {
    let last = "";
    const timer = setInterval(() => {
      if (document.visibilityState === "hidden") return;
      call("update_state").then((state) => {
        const key = JSON.stringify(state);
        if (key !== last) { last = key; listener(state); }
      }, () => undefined);
    }, 500);
    return () => clearInterval(timer);
  };
  const api = {
    fetchVaultStatus: () => call("vault_status"),
    onVaultState: watchVaultState,
    onUpdateState: watchUpdates,
    getUpdateState: () => call("update_state"),
    recordVaultActivity: (sessionId) => call("vault_activity", { sessionId }),
    setupVault: (payload, sessionId) => call("vault_setup", { sessionId, payload }),
    unlockVault: (payload, sessionId) => call("vault_unlock", { sessionId, payload }),
    lockVault: (sessionId) => call("vault_lock", { sessionId }),
    recoverVault: (payload, sessionId) => call("vault_recover", { sessionId, payload }),
    prepareRecoveryKey: (payload, sessionId) => call("recovery_key_prepare", { sessionId, payload }),
    confirmRecoveryKey: (payload, sessionId) => call("recovery_key_confirm", { sessionId, payload }),
    cancelRecoveryKey: (payload, sessionId) => call("recovery_key_cancel", { sessionId, payload }),
    saveRecoveryKey: (payload, sessionId) => call("recovery_key_save", { sessionId, payload }),
    disableRecoveryKey: (payload, sessionId) => call("recovery_key_disable", { sessionId, payload }),
    getHelloAvailability: () => call("hello_status"),
    unlockWithHello: (sessionId) => call("hello_unlock", { sessionId }),
    enableHello: (payload, sessionId) => call("hello_enable", { sessionId, payload }),
    setHelloMaxAge: (payload, sessionId) => call("hello_set_max_age", { sessionId, payload }),
    disableHello: (payload, sessionId) => call("hello_disable", { sessionId, payload }),
    fetchEntries: (sessionId) => call("entries_list", { sessionId }),
    fetchEntry: (id, sessionId) => call("entries_get", { sessionId, id }),
    createEntry: (payload, sessionId) => call("entries_create", { sessionId, payload }),
    updateEntry: (id, payload, sessionId) => call("entries_update", { sessionId, id, payload }),
    deleteEntry: (id, sessionId) => call("entries_delete", { sessionId, id }),
    setEntriesGroup: (payload, sessionId) => call("entries_set_group", { sessionId, payload }),
    setEntryIcon: (id, icon, sessionId) => call("entry_icon_set", { sessionId, id, icon }),
    setEntryFavorite: (id, favorite, sessionId) => call("entry_favorite_set", { sessionId, id, favorite }),
    recordEntryUse: (id, sessionId) => call("entry_use_record", { sessionId, id }),
    openEntryUrl: (id, sessionId) => call("entry_url_open", { sessionId, id }),
    setAutoLock: (payload, sessionId) => call("settings_auto_lock_set", { sessionId, payload }),
    getGlobalShortcut: () => call("settings_global_shortcut_get"),
    setGlobalShortcut: (payload, sessionId) => call("settings_global_shortcut_set", { sessionId, payload }),
    getDesktopSettings: () => call("settings_desktop_get"),
    setDesktopSettings: (payload, sessionId) => call("settings_desktop_set", { sessionId, payload }),
    setPasswordDrag: (enabled, sessionId) => call("settings_password_drag_set", { sessionId, enabled }),
    dragEntryLoginId: (id, sessionId) => call("entry_login_id_drag", { sessionId, id }),
    dragEntryPassword: (id, sessionId) => call("entry_password_drag", { sessionId, id }),
    // main.rs fills in the language before the page loads, so nothing is drawn in another one first.
    initialLanguage: "__INITIAL_LANGUAGE__",
    getLanguage: () => call("language_get"),
    setLanguage: (setting) => call("language_set", { setting }),
    quitApp: () => call("app_quit"),
    generatePassword: (options, sessionId) => call("password_generate", { sessionId, options }),
    exportBackup: (payload, sessionId) => call("backup_export", { sessionId, payload }),
    restoreBackup: (payload, sessionId) => call("backup_restore", { sessionId, payload }),
    auditVault: (sessionId) => call("vault_audit", { sessionId }),
    runVaultMaintenance: (payload, sessionId) => call("vault_maintenance", { sessionId, payload }),
    copyText: (value, sessionId) => call("clipboard_write", { sessionId, value }),
    checkForUpdates: () => call("update_check"),
    downloadUpdate: () => call("update_download"),
    installUpdate: (hasUnsavedChanges) => call("update_install", { hasUnsavedChanges }),
    openReleasePage: () => call("update_open_releases"),
    // The title bar's buttons. They act on this window only and never reach the vault.
    minimizeWindow: () => call("plugin:window|minimize", { label: "main" }),
    toggleMaximizeWindow: () => call("plugin:window|toggle_maximize", { label: "main" }),
    closeWindow: () => call("plugin:window|close", { label: "main" }),
    isWindowMaximized: () => call("plugin:window|is_maximized", { label: "main" }),
    // The compact layout and always-on-top are app commands, so the screen can pick only between fixed layouts.
    setCompactWindow: (compact) => call("window_set_compact", { compact }),
    setAlwaysOnTop: (onTop) => call("window_set_always_on_top", { onTop })
  };
  Object.defineProperty(window, "passwordManager", { value: Object.freeze(api) });
})();
