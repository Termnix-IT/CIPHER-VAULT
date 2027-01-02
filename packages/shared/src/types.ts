export type PasswordEntrySummary = {
  type?: "login";
  id: string;
  serviceName: string;
  loginId: string;
  tags: string[];
  group: string | null;
  updatedAt: string;
  /** The list icon, kept inside the entry. Without it the list shows the first letter. */
  icon?: EntryIcon;
  /** Present only on a favorite. Kept inside the entry, like the icon. */
  favorite?: true;
  /** When the user last copied from or opened the entry. Kept inside the entry, like the icon. */
  lastUsedAt?: string;
};

export type PasswordEntry = PasswordEntrySummary & {
  passwordChangedAt: string | null;
  password: string;
  notes: string;
  url: string;
  createdAt: string;
};

export type PasswordEntryUpsertPayload = {
  serviceName: string;
  loginId: string;
  password: string;
  notes?: string;
  url?: string;
  tags?: string[];
  group?: string;
};

export type VaultEntryType = "login" | "apiKey" | "creditCard" | "financial";
type AdditionalEntrySummary = Omit<PasswordEntrySummary, "type" | "loginId"> & { loginId?: never };
type AdditionalEntry = Omit<PasswordEntry, "type" | "loginId" | "password" | "passwordChangedAt"> & {
  loginId?: never; password?: never; passwordChangedAt?: never;
};
type AdditionalEntryPayload = Omit<PasswordEntryUpsertPayload, "loginId" | "password">;
export type ApiKeyEntry = AdditionalEntry & {
  type: "apiKey";
  apiKey: { key: string; keyId: string; expiresOn: string | null };
};
export type CreditCardEntry = AdditionalEntry & {
  type: "creditCard";
  card: { number: string; cardholder: string; expiryMonth: string | null; securityCode: string };
};
export type FinancialExtraSecret = { label: string; value: string };
export type FinancialEntry = AdditionalEntry & {
  type: "financial";
  financial: { loginId: string; loginPassword: string; tradingPassword: string; extraSecrets: FinancialExtraSecret[] };
};
export type VaultEntry = PasswordEntry | ApiKeyEntry | CreditCardEntry | FinancialEntry;
export type VaultEntrySummary = PasswordEntrySummary | (AdditionalEntrySummary & { type: "apiKey" }) |
  (AdditionalEntrySummary & { type: "creditCard"; cardLast4: string }) | (AdditionalEntrySummary & { type: "financial" });
export type VaultEntryUpsertPayload = PasswordEntryUpsertPayload |
  (AdditionalEntryPayload & { type: "apiKey"; apiKey: { key: string; keyId?: string; expiresOn?: string } }) |
  (AdditionalEntryPayload & { type: "creditCard"; card: { number: string; cardholder?: string; expiryMonth?: string; securityCode?: string } }) |
  (AdditionalEntryPayload & { type: "financial"; financial: { loginId: string; loginPassword: string; tradingPassword?: string; extraSecrets?: FinancialExtraSecret[] } });

/** The list icon of one entry. Colors and symbols are preset names; an image is a PNG data URL of at most 32 KB. */
export type EntryIcon =
  | { kind: "letter"; color: string }
  | { kind: "symbol"; symbol: string; color: string }
  | { kind: "image"; image: string };

/** group null removes the items from their group. */
export type EntriesGroupPayload = { ids: string[]; group: string | null };

export type PasswordGenerationOptions = {
  length?: number;
  includeUppercase?: boolean;
  includeLowercase?: boolean;
  includeNumbers?: boolean;
  includeSymbols?: boolean;
};

export type PasswordGenerationResult = {
  password: string;
};

export type VaultLockReason = "manual" | "idle" | "clock-change" | "reset" | "window-closed" | "renderer-gone" | "update"
  | "screen-lock" | "screen-unlock" | "suspend" | "resume";

export type VaultSessionState = {
  sessionId: string;
  isUnlocked: boolean;
  /** null when auto-lock is turned off. */
  idleTimeoutMs: number | null;
  lockReason?: VaultLockReason;
};

/** The auto-lock times the settings offer, in minutes; null turns auto-lock off. */
export const AUTO_LOCK_MINUTES = [1, 5, 10, 15, 30, 60, 120] as const;
export type AutoLockMinutes = (typeof AUTO_LOCK_MINUTES)[number] | null;
export type AutoLockPayload = { autoLockMinutes: AutoLockMinutes };
/** The system-wide shortcut that brings the window forward, as "Ctrl+Alt+Space"; null when off. */
export type GlobalShortcutPayload = { shortcut: string | null; summonCompact: boolean };
/** error is a code of error-codes.json. registered is false when Windows refused the saved shortcut, for example because another app holds it. */
export type GlobalShortcutState = GlobalShortcutPayload & { registered: boolean; error: string | null };
/** The tray and sign-in start. autostart is the requested state of the Windows sign-in entry. */
export type DesktopSettingsPayload = { closeToTray: boolean; trayNotice: boolean; autostart: boolean };
/**
 * available is false on a test or development folder, where the app may not register itself.
 * blocked is true when the user turned the entry off in Windows (Task Manager or Settings).
 */
export type DesktopSettingsState = Omit<DesktopSettingsPayload, "autostart"> & {
  autostart: { available: boolean; enabled: boolean; blocked: boolean };
  /** Whether a login's password can be dragged into another app. Off until the user turns it on. */
  dragPassword: boolean;
};
export type Language = "ja" | "en";
export type LanguageSetting = "auto" | Language;
/** language is what the setting means now; system is what "auto" means on this PC. */
export type LanguageState = { setting: LanguageSetting; language: Language; system: Language };

export type VaultStatus = VaultSessionState & {
  isConfigured: boolean;
  /** The auto-lock time in minutes, null when it is turned off. */
  autoLockMinutes?: AutoLockMinutes;
  /** Only before setup: a vault of the legacy format is in the data folder, which this version cannot open. */
  legacyVaultFound?: boolean;
  maintenance?: VaultMaintenanceState;
  /** Read while locked too, so the lock screen knows whether a recovery key can be used. */
  recoveryKey?: RecoveryKeyState;
  /** Read while locked too, so the lock screen knows whether Windows Hello can open the vault. */
  windowsHello?: WindowsHelloState;
};

/** How long after the master password was last entered it is needed again. null asks for it only after the app starts. */
export const HELLO_MAX_AGE_HOURS = [12, 24, 168] as const;
export type HelloMaxAgeHours = typeof HELLO_MAX_AGE_HOURS[number] | null;
/** invalid: it was turned on but can no longer be used. ready: Windows Hello can open the vault now, without the master password. */
export type WindowsHelloState = { state: "off" } | { state: "invalid" } | { state: "on"; ready: boolean; maxAgeHours: HelloMaxAgeHours };
export type WindowsHelloAvailability = { available: true } | { available: false; reason: "notSetUp" | "noTpm" };
export type WindowsHelloPayload = { masterPassword: string; maxAgeHours: HelloMaxAgeHours };

/** keyId is a short name for telling written-down keys apart. It is not secret. */
export type RecoveryKeyState = { enabled: boolean; keyId?: string };
/** A new recovery key, which takes effect only once it has been entered again. */
export type PreparedRecoveryKey = { preparedId: string; keyId: string; lines: string[] };
export type RecoveryKeyAuthorizationPayload = { masterPassword: string };
export type PreparedRecoveryKeyPayload = { preparedId: string };
export type RecoveryKeyConfirmPayload = { preparedId: string; recoveryKey: string };
export type VaultRecoverPayload = { recoveryKey: string; newMasterPassword: string; confirmNewMasterPassword: string };

export type VaultMaintenanceOperation = "rekey" | "reset" | "recover";
export type VaultMaintenanceState = {
  state: "ready" | "running" | "recovery-required";
  format: "v2" | "unknown";
  operation?: VaultMaintenanceOperation;
  recoveryOperation?: "rekey" | "reset";
  sourceSessionId?: string;
};
export type VaultMaintenancePayload = {
  operation: VaultMaintenanceOperation;
  masterPassword: string;
  newMasterPassword: string;
  confirmNewMasterPassword: string;
  backupPassphrase: string;
  confirmBackupPassphrase?: string;
  confirmation?: "RESET_ALL_DATA";
};

export type VaultSetupPayload = {
  masterPassword: string;
};

export type VaultUnlockPayload = {
  masterPassword: string;
};

export type VaultMetadataRecord = {
  id: number;
  passwordSalt: string;
  passwordVerifier: string;
  kdfParams: string;
  createdAt: string;
  updatedAt: string;
};

export type PasswordManagerDesktopApi = {
  runVaultMaintenance: (payload: VaultMaintenancePayload, sessionId: string) => Promise<VaultStatus>;
  exportBackup: (payload: BackupExportPayload, sessionId: string) => Promise<BackupFile>;
  restoreBackup: (payload: BackupRestorePayload, sessionId: string) => Promise<{ restoredCount: number }>;
  auditVault: (sessionId: string) => Promise<SecurityAudit>;
  getUpdateState: () => Promise<AppUpdateState>;
  checkForUpdates: () => Promise<void>;
  downloadUpdate: () => Promise<void>;
  installUpdate: (hasUnsavedChanges: boolean) => Promise<false | void>;
  openReleasePage: () => Promise<void>;
  onUpdateState: (listener: (state: AppUpdateState) => void) => () => void;
  fetchVaultStatus: () => Promise<VaultStatus>;
  /** Called when the desktop announces a lock or an unlock; the screen then reads the status. */
  onVaultState: (listener: () => void) => () => void;
  recordVaultActivity: (sessionId: string) => Promise<VaultStatus>;
  setupVault: (payload: VaultSetupPayload, sessionId: string) => Promise<VaultStatus>;
  unlockVault: (payload: VaultUnlockPayload, sessionId: string) => Promise<VaultStatus>;
  lockVault: (sessionId: string) => Promise<VaultStatus>;
  /** Sets a new master password with the recovery key. The vault stays locked. */
  recoverVault: (payload: VaultRecoverPayload, sessionId: string) => Promise<VaultStatus>;
  prepareRecoveryKey: (payload: RecoveryKeyAuthorizationPayload, sessionId: string) => Promise<PreparedRecoveryKey>;
  confirmRecoveryKey: (payload: RecoveryKeyConfirmPayload, sessionId: string) => Promise<VaultStatus>;
  cancelRecoveryKey: (payload: PreparedRecoveryKeyPayload, sessionId: string) => Promise<void>;
  /** Asks where to save the prepared key as a text file. */
  saveRecoveryKey: (payload: PreparedRecoveryKeyPayload, sessionId: string) => Promise<{ saved: boolean }>;
  disableRecoveryKey: (payload: RecoveryKeyAuthorizationPayload, sessionId: string) => Promise<VaultStatus>;
  /** Whether Windows Hello can be used on this PC. Needs no session. */
  getHelloAvailability: () => Promise<WindowsHelloAvailability>;
  unlockWithHello: (sessionId: string) => Promise<VaultStatus>;
  enableHello: (payload: WindowsHelloPayload, sessionId: string) => Promise<VaultStatus>;
  setHelloMaxAge: (payload: WindowsHelloPayload, sessionId: string) => Promise<VaultStatus>;
  disableHello: (payload: RecoveryKeyAuthorizationPayload, sessionId: string) => Promise<VaultStatus>;
  fetchEntries: (sessionId: string) => Promise<{ items: VaultEntrySummary[] }>;
  fetchEntry: (id: string, sessionId: string) => Promise<VaultEntry>;
  createEntry: (payload: VaultEntryUpsertPayload, sessionId: string) => Promise<VaultEntry>;
  updateEntry: (id: string, payload: VaultEntryUpsertPayload, sessionId: string) => Promise<VaultEntry>;
  deleteEntry: (id: string, sessionId: string) => Promise<{ success: boolean }>;
  setEntriesGroup: (payload: EntriesGroupPayload, sessionId: string) => Promise<{ updatedCount: number }>;
  setEntryIcon: (id: string, icon: EntryIcon | null, sessionId: string) => Promise<VaultEntrySummary>;
  setEntryFavorite: (id: string, favorite: boolean, sessionId: string) => Promise<VaultEntrySummary>;
  recordEntryUse: (id: string, sessionId: string) => Promise<VaultEntrySummary>;
  /** Opens the entry's own URL in the default browser; only http and https addresses open. */
  openEntryUrl: (id: string, sessionId: string) => Promise<void>;
  setAutoLock: (payload: AutoLockPayload, sessionId: string) => Promise<VaultStatus>;
  getGlobalShortcut: () => Promise<GlobalShortcutState>;
  setGlobalShortcut: (payload: GlobalShortcutPayload, sessionId: string) => Promise<GlobalShortcutState>;
  getDesktopSettings: () => Promise<DesktopSettingsState>;
  setDesktopSettings: (payload: DesktopSettingsPayload, sessionId: string) => Promise<DesktopSettingsState>;
  setPasswordDrag: (enabled: boolean, sessionId: string) => Promise<DesktopSettingsState>;
  /** Drags a login's ID into another app, as dragEntryPassword does. It needs no setting. */
  dragEntryLoginId: (id: string, sessionId: string) => Promise<boolean>;
  /** Drags a login's password into another app. Resolves once the drag is over, true if a window took it or it was typed there. */
  dragEntryPassword: (id: string, sessionId: string) => Promise<boolean>;
  /** The language when the page was loaded, for the first drawing. */
  initialLanguage: Language;
  getLanguage: () => Promise<LanguageState>;
  setLanguage: (setting: LanguageSetting) => Promise<LanguageState>;
  /** Quits the app completely, unlike closing the window while the tray setting is on. */
  quitApp: () => Promise<void>;
  generatePassword: (options: PasswordGenerationOptions, sessionId: string) => Promise<PasswordGenerationResult>;
  copyText: (value: string, sessionId: string) => Promise<void>;
  minimizeWindow: () => Promise<void>;
  toggleMaximizeWindow: () => Promise<void>;
  closeWindow: () => Promise<void>;
  isWindowMaximized: () => Promise<boolean>;
  setCompactWindow: (compact: boolean) => Promise<void>;
  setAlwaysOnTop: (onTop: boolean) => Promise<void>;
};

export type BackupExportPayload = { masterPassword: string; passphrase: string };
export type BackupFile = { fileName: string; content: string };
export type BackupRestorePayload = { passphrase: string; content: string };
export type AuditIssue = "weak" | "duplicate" | "oldPassword" | "missingUrl" | "staleEntry";
export type SecurityAudit = {
  score: number | null;
  total: number;
  checkedAt: string;
  unknownPasswordAgeCount: number;
  counts: Record<AuditIssue, number>;
  items: { id: string; serviceName: string; loginId: string; issues: AuditIssue[] }[];
};

export type AppUpdateState = {
  status: "idle" | "checking" | "available" | "current" | "downloading" | "downloaded" | "installing" | "error" | "unsupported";
  currentVersion: string;
  latestVersion?: string;
  releaseNotes?: string;
  progress?: number;
  /** A code of error-codes.json. */
  errorCode?: string;
};
