import { useEffect, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from "react";
import { AUTO_LOCK_MINUTES, type AutoLockMinutes, type DesktopSettingsState, type GlobalShortcutState, type LanguageSetting, type LanguageState, type RecoveryKeyState, type WindowsHelloAvailability, type WindowsHelloState } from "@password-manager/shared/types";
import { fetchVaultStatus, getDesktopSettings, getGlobalShortcut, getHelloAvailability, setAutoLock, setDesktopSettings, setGlobalShortcut, setPasswordDrag } from "../lib/api";
import { askConfirm } from "../lib/confirm";
import type { DesignMode } from "../lib/design-mode";
import { showModalDialog } from "../lib/modal";
import { globalShortcutOf, type ShortcutProblem } from "../lib/shortcuts";
import { errorText, LANGUAGE_NAMES, t, type LiveText } from "../lib/i18n";
import { CheckIcon, CloseIcon, DisplayIcon, LockIcon, WarningIcon, WindowIcon } from "./Icons";
import type { RecoveryKeyPurpose } from "./RecoveryKeyDialog";
import type { WindowsHelloPurpose } from "./WindowsHelloDialog";

const OFF = "off";
const CATEGORIES = [["security", LockIcon], ["display", DisplayIcon], ["window", WindowIcon]] as const;
type Category = typeof CATEGORIES[number][0];
const DESIGNS: DesignMode[] = ["simple", "luminous"];
/** What each item holds. A failure shows under the item it is about. */
type Values = { autoLock: string; drag: boolean; language: LanguageSetting | ""; hotkey: string | null; compact: boolean; tray: boolean; notice: boolean; autostart: boolean };
type Item = keyof Values;
const CATEGORY_OF: Record<Item | "design", Category> = { autoLock: "security", drag: "security", language: "display", design: "display", hotkey: "window", compact: "window", tray: "window", notice: "window", autostart: "window" };
/** Changes shown but not yet saved. The number tells the latest change of an item from those before it. */
type Pending = { [K in Item]?: { change: number; value: Values[K] } };
type Problem = { text: LiveText; restored: boolean };
type Notice = { text: LiveText; warn?: boolean };
type TraySettings = { closeToTray: boolean; trayNotice: boolean; autostart: boolean };
const lockChoice = (minutes: AutoLockMinutes | undefined) => minutes === undefined ? "" : minutes === null ? OFF : String(minutes);
const without = <T extends object>(record: T, key: keyof T): T => { const { [key]: _dropped, ...rest } = record; return rest as T; };

type SettingsDialogProps = {
  open: boolean;
  autoLockMinutes: AutoLockMinutes | undefined;
  onClose: () => void;
  /** Runs one write after those before it, and drops it once the vault has locked, so it never lands in the next session. */
  onWrite: <T>(task: () => Promise<T>) => Promise<T>;
  /** A change made just before closing could not be saved, so the dialog is no longer there to say it. */
  onLateFailure: (cause: unknown) => void;
  /** null until the desktop has answered. */
  language: LanguageState | null;
  onLanguageChange: (setting: LanguageSetting) => Promise<void>;
  designMode: DesignMode;
  /** False when the choice lasts only until the app quits. */
  onDesignModeChange: (mode: DesignMode) => boolean;
  /** The saved settings, for what the rest of the screen shows by them. */
  onDesktopSettings: (settings: DesktopSettingsState) => void;
  recoveryKey: RecoveryKeyState | undefined;
  /** Opens the dialog that enables, reissues or disables the recovery key. */
  onRecoveryKey: (purpose: RecoveryKeyPurpose) => void;
  hello: WindowsHelloState | undefined;
  /** The same for unlocking with Windows Hello. */
  onHello: (purpose: WindowsHelloPurpose) => void;
};

/**
 * The app's settings: the categories on the left, the chosen one's items on the right. Every change is saved as it
 * is made, so there is nothing to forget when closing. The two that make the vault less safe ask first: turning the
 * auto-lock off and letting passwords be dragged. Windows Hello and the recovery key go through their own dialogs,
 * which ask for the master password. The auto-lock time is kept beside the vault, so it applies before unlocking too;
 * the call-up shortcut, the tray and the start at sign-in belong to the desktop (global_hotkey.rs, tray.rs, autostart.rs).
 */
export function SettingsDialog({ open, autoLockMinutes, onClose, onWrite, onLateFailure, language, onLanguageChange, designMode, onDesignModeChange, onDesktopSettings, recoveryKey, onRecoveryKey, hello, onHello }: SettingsDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const tabs = useRef<Partial<Record<Category, HTMLButtonElement | null>>>({});
  const [category, setCategory] = useState<Category>("security");
  // What is saved. The time and the language come from the app; the rest is read here and after each write.
  const [desktop, setDesktop] = useState<DesktopSettingsState | null>(null);
  const [desktopLoadFailed, setDesktopLoadFailed] = useState(false);
  const [hotkey, setHotkey] = useState<GlobalShortcutState | null>(null);
  const [hotkeyLoadFailed, setHotkeyLoadFailed] = useState(false);
  // The same for the writes, which build on what the ones before them left, also after the dialog has closed.
  const saved = useRef<{ desktop: DesktopSettingsState | null; hotkey: GlobalShortcutState | null }>({ desktop: null, hotkey: null });
  const [pending, setPending] = useState<Pending>({});
  const [problems, setProblems] = useState<Partial<Record<Item | "design", Problem>>>({});
  const [notice, setNotice] = useState<Notice | null>(null);
  const [recording, setRecording] = useState(false);
  const [keyProblem, setKeyProblem] = useState<ShortcutProblem | null>(null);
  const [availability, setAvailability] = useState<WindowsHelloAvailability | null>(null);
  // Each opening reads the settings again; an answer for an earlier opening is dropped.
  const opening = useRef(0);
  const changes = useRef(0);
  const latest = useRef<Partial<Record<Item, number>>>({});
  const returnFocus = useRef<HTMLElement | null>(null);

  const shown = <K extends Item>(item: K, value: Values[K]): Values[K] => pending[item] ? pending[item].value : value;
  const autoLock = shown("autoLock", lockChoice(autoLockMinutes));
  const languageChoice = shown("language", language?.setting ?? "");
  const shortcut = shown("hotkey", hotkey?.shortcut ?? null), summonCompact = shown("compact", hotkey?.summonCompact ?? true);
  const closeToTray = shown("tray", desktop?.closeToTray ?? true), trayNotice = shown("notice", desktop?.trayNotice ?? true);
  const autostart = shown("autostart", desktop?.autostart.enabled ?? false), dragPassword = shown("drag", desktop?.dragPassword ?? false);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open && !dialog.open) {
      setCategory("security"); setPending({}); setProblems({}); setNotice(null); setKeyProblem(null); setRecording(false);
      setDesktopLoadFailed(false); setHotkeyLoadFailed(false);
      const reading = ++opening.current;
      // Read on every opening, because the user may have set up Windows Hello meanwhile.
      setAvailability(null);
      void getHelloAvailability().catch((): WindowsHelloAvailability => ({ available: false, reason: "notSetUp" }))
        .then((state) => { if (reading === opening.current) setAvailability(state); });
      // In turn with the writes, so a change still being saved from the last opening is in what is read.
      void onWrite(getDesktopSettings).then((state) => {
        if (reading === opening.current) { keepDesktop(state); setDesktop(state); }
      }, () => { if (reading === opening.current) setDesktopLoadFailed(true); });
      void onWrite(getGlobalShortcut).then((state) => {
        if (reading === opening.current) { saved.current.hotkey = state; setHotkey(state); }
      }, () => { if (reading === opening.current) setHotkeyLoadFailed(true); });
      returnFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      showModalDialog(dialog);
      // The chosen category rather than the close button, so the arrow keys move between them at once.
      tabs.current.security?.focus();
    } else if (!open && dialog.open) dialog.close();
  }, [open]);

  function closed() {
    opening.current++;
    // What was read is dropped, so the next opening never shows, usable, the values of this one.
    setDesktop(null); setHotkey(null); setPending({});
    onClose();
    // The rest of the page takes the focus again only after this event, unless something has it already, such as the lock screen.
    const target = returnFocus.current;
    setTimeout(() => {
      const unfocused = !document.activeElement || document.activeElement === document.body;
      if (unfocused && target?.isConnected && !target.closest("[inert]")) target.focus();
    });
  }

  function keepDesktop(state: DesktopSettingsState) { saved.current.desktop = state; onDesktopSettings(state); }

  /** Reads what is really saved for an item, for after a write that was answered with an error. */
  async function reread(item: Item): Promise<Values[Item] | undefined> {
    if (item === "autoLock") return lockChoice((await fetchVaultStatus()).autoLockMinutes);
    if (item === "language") return undefined;
    if (item === "hotkey" || item === "compact") {
      const state = saved.current.hotkey = await getGlobalShortcut();
      // A key kept in the settings but not registered does not work, so asking for it again has not succeeded.
      if (item === "hotkey") return state.shortcut && !state.registered ? undefined : state.shortcut;
      return state.summonCompact;
    }
    const state = await getDesktopSettings();
    keepDesktop(state);
    return { drag: state.dragPassword, tray: state.closeToTray, notice: state.trayNotice, autostart: state.autostart.enabled }[item];
  }

  /**
   * Shows a change at once and saves it. When the write fails, what is saved is read again: an error may also come
   * from the check after a write that took effect, and then the screen must not say it was undone.
   */
  function save<K extends Item>(item: K, value: Values[K], write: () => Promise<Notice>) {
    const change = latest.current[item] = ++changes.current, during = opening.current;
    const here = () => during === opening.current && dialogRef.current?.open === true;
    setPending((all) => ({ ...all, [item]: { change, value } }));
    setProblems((all) => without(all, item));
    void onWrite(async () => {
      let done: Notice | null = null, cause: unknown, unknownState = false;
      try { done = await write(); }
      catch (reason) {
        cause = reason;
        try { if (await reread(item) === value) done = { text: () => t.settings.saved }; }
        // What the write left is unknown, so the next one reads it first instead of putting old values back.
        catch { unknownState = true; saved.current = { desktop: null, hotkey: null }; }
      }
      if (!here()) { if (!done) onLateFailure(cause); return; }
      if (item !== "autoLock" && item !== "language") {
        const isHotkey = item === "hotkey" || item === "compact";
        // Rather than showing a value that may be wrong, the item says it could not be read.
        if (unknownState) { if (isHotkey) { setHotkey(null); setHotkeyLoadFailed(true); } else { setDesktop(null); setDesktopLoadFailed(true); } }
        else if (isHotkey) setHotkey(saved.current.hotkey);
        else setDesktop(saved.current.desktop);
      }
      // A newer change of the same item is still to come, and its answer is the one that counts.
      if (latest.current[item] !== change) return;
      setPending((all) => without(all, item));
      setNotice(done);
      if (!done) setProblems((all) => ({ ...all, [item]: { text: () => errorText(cause, t.settings.saveFailed), restored: !unknownState } }));
    }).catch((cause: unknown) => { if (!here()) onLateFailure(cause); });
  }

  /** Asks before a change that makes the vault less safe. The answer counts only while this opening lasts. */
  async function agreed(question: string, message: string, confirmLabel: string) {
    const during = opening.current;
    return await askConfirm({ title: question, message, confirmLabel }) && during === opening.current;
  }

  async function changeAutoLock(choice: string) {
    if (choice === OFF && !await agreed(t.settings.offQuestion, `${t.settings.offWarning}${t.common.sentenceGap}${t.settings.offWarningNote}`, t.settings.offConfirm)) return;
    const minutes = choice === OFF ? null : Number(choice) as Exclude<AutoLockMinutes, null>;
    save("autoLock", choice, async () => {
      await setAutoLock({ autoLockMinutes: minutes });
      return { text: () => minutes === null ? t.settings.autoLockOff : t.settings.autoLockOn(minutes) };
    });
  }

  async function changeDrag(allowed: boolean) {
    if (allowed && !await agreed(t.settings.dragQuestion, `${t.settings.dragPasswordWarning}${t.common.sentenceGap}${t.settings.dragPasswordWarningNote}`, t.settings.dragConfirm)) return;
    save("drag", allowed, async () => {
      const state = await setPasswordDrag(allowed);
      keepDesktop(state);
      return { text: () => state.dragPassword ? t.settings.dragOn : t.settings.dragOff };
    });
  }

  function changeTray(item: "tray" | "notice" | "autostart", value: boolean, change: Partial<TraySettings>, said: (state: DesktopSettingsState) => Notice) {
    save(item, value, async () => {
      // The three are saved together, so the other two keep what the changes before this one left.
      const before = saved.current.desktop ?? await getDesktopSettings();
      const state = await setDesktopSettings({ closeToTray: before.closeToTray, trayNotice: before.trayNotice, autostart: before.autostart.enabled, ...change });
      keepDesktop(state);
      return said(state);
    });
  }

  function changeHotkey(value: string | null) {
    setKeyProblem(null);
    save("hotkey", value, async () => {
      const state = saved.current.hotkey = await setGlobalShortcut({ shortcut: value, summonCompact: (saved.current.hotkey ?? await getGlobalShortcut()).summonCompact });
      return { text: () => state.shortcut ? t.settings.hotkeyOn(state.shortcut) : t.settings.hotkeyOff };
    });
  }

  function changeSummonCompact(value: boolean) {
    save("compact", value, async () => {
      const state = saved.current.hotkey = await setGlobalShortcut({ shortcut: (saved.current.hotkey ?? await getGlobalShortcut()).shortcut, summonCompact: value });
      return { text: () => state.summonCompact ? t.settings.summonCompactOn : t.settings.summonCompactOff };
    });
  }

  function changeLanguage(setting: LanguageSetting) {
    save("language", setting, async () => { await onLanguageChange(setting); return { text: () => t.settings.languageSaved }; });
  }

  function changeDesign(mode: DesignMode) {
    if (mode === designMode) return;
    const kept = onDesignModeChange(mode);
    setNotice(kept ? { text: () => t.settings.designSaved(t.settings.designs[mode]) } : null);
    setProblems((all) => kept ? without(all, "design") : { ...all, design: { text: () => t.settings.designNotKept, restored: false } });
  }

  function record(event: ReactKeyboardEvent) {
    if (!recording) return;
    // Tab leaves the button as usual, and a key typed into the input method is not a shortcut.
    if (event.key === "Tab" && !event.ctrlKey && !event.altKey) { setRecording(false); setKeyProblem(null); return; }
    if (event.nativeEvent.isComposing || event.keyCode === 229) return;
    // The other keys are read here only: the app's shortcuts never see them. Escape reaches the dialog's onCancel instead.
    event.preventDefault(); event.stopPropagation();
    if (event.repeat) return;
    const named = globalShortcutOf(event.nativeEvent);
    if (!named) return;
    if ("problem" in named) { setKeyProblem(named.problem); return; }
    setRecording(false); setKeyProblem(null);
    if (named.text !== shortcut || !hotkey?.registered) changeHotkey(named.text);
  }

  function moveBetweenTabs(event: ReactKeyboardEvent) {
    const names = CATEGORIES.map(([name]) => name), at = names.indexOf(category);
    const next = event.key === "ArrowDown" || event.key === "ArrowRight" ? names[(at + 1) % names.length]
      : event.key === "ArrowUp" || event.key === "ArrowLeft" ? names[(at + names.length - 1) % names.length]
      : event.key === "Home" ? names[0] : event.key === "End" ? names[names.length - 1] : undefined;
    if (!next) return;
    event.preventDefault();
    choose(next); tabs.current[next]?.focus();
  }

  function problemOf(item: Item | "design") {
    const problem = problems[item];
    return problem && <p className="settings-error" role="alert"><WarningIcon /><span>{problem.text()}{problem.restored && <span className="settings-note-line">{t.settings.putBack}</span>}</span></p>;
  }
  const hasProblem = (name: Category) => (Object.keys(problems) as (Item | "design")[]).some((item) => CATEGORY_OF[item] === name);
  /** What was said about a change goes with its category, so it never stands under another one. */
  const choose = (name: Category) => { setCategory(name); setNotice(null); };
  const warning = (text: string) => <p className="settings-warning" role="note"><WarningIcon /><span>{text}</span></p>;
  const desktopNote = (text: string) => desktop === null && desktopLoadFailed ? t.settings.loadFailed : text;
  const stateTag = (state: "on" | "off" | "stopped") => <span className={`settings-state settings-state--${state}`}>
    {state === "on" ? <CheckIcon /> : state === "stopped" && <WarningIcon />}{state === "on" ? t.settings.on : state === "off" ? t.settings.off : t.settings.stopped}</span>;

  /** One item: its name and what it does on the left, its control on the right, and what is wrong with it below both. */
  function row(id: string, label: ReactNode, note: ReactNode, control: ReactNode, below?: ReactNode, className = "") {
    return <div className={`settings-row ${className}`} role="group" aria-labelledby={`settings-${id}-label`} aria-describedby={note ? `settings-${id}-note` : undefined}>
      <span className="settings-row-text">
        <span className="settings-row-label">{label}</span>
        {note && <span className="settings-row-note" id={`settings-${id}-note`}>{note}</span>}
      </span>
      <span className="settings-row-control">{control}</span>
      {below}
    </div>;
  }
  /** An item that is on or off. The whole row presses the switch. */
  function switchRow(id: string, label: string, note: string, checked: boolean, disabled: boolean, onChange: (checked: boolean) => void, below?: ReactNode) {
    return <div className="settings-row settings-row--switch">
      <label className="settings-row-press">
        <span className="settings-row-text">
          <span className="settings-row-label" id={`settings-${id}-label`}>{label}</span>
          {note && <span className="settings-row-note" id={`settings-${id}-note`}>{note}</span>}
        </span>
        <input className="settings-switch" type="checkbox" role="switch" checked={checked} disabled={disabled} onChange={(event) => onChange(event.target.checked)}
          aria-labelledby={`settings-${id}-label`} aria-describedby={note ? `settings-${id}-note` : undefined} />
      </label>
      {below}
    </div>;
  }

  const panels: Record<Category, () => ReactNode> = {
    security: () => <>
      <div className="settings-card">
        {row("auto-lock", <label id="settings-auto-lock-label" htmlFor="settings-auto-lock">{t.settings.autoLock}</label>, t.settings.autoLockNote,
          <select className="settings-select" id="settings-auto-lock" value={autoLock} aria-describedby="settings-auto-lock-note" onChange={(event) => void changeAutoLock(event.target.value)}>
            {autoLock === "" && <option value="" disabled>{t.common.loading}</option>}
            {AUTO_LOCK_MINUTES.map((minutes) => <option key={minutes} value={minutes}>{t.settings.afterIdle(minutes, minutes === 15)}</option>)}
            <option value={OFF}>{t.settings.off}</option>
          </select>,
          <>{autoLock === OFF && warning(t.settings.offWarning)}{problemOf("autoLock")}</>)}
      </div>
      {(hello || recoveryKey) && <div className="settings-card">
        {hello && row("hello", <><span id="settings-hello-label">{t.hello.name}</span>{stateTag(hello.state === "invalid" ? "stopped" : hello.state)}</>,
          availability?.available === false ? t.hello.unavailable[availability.reason]
            : hello.state === "invalid" ? t.hello.stateInvalid : hello.state === "on" ? <>{t.hello.note}{t.common.sentenceGap}{t.hello.stateOn(hello.maxAgeHours)}</> : t.hello.note,
          (hello.state === "on" ? ["change", "disable"] as const : hello.state === "invalid" ? ["enable", "disable"] as const : ["enable"] as const).map((purpose) =>
            <button key={purpose} className={`btn btn--small${purpose === "disable" ? " settings-disable" : ""}`} type="button"
              disabled={purpose === "enable" && !availability?.available} onClick={() => onHello(purpose)}>{t.hello.actions[purpose]}</button>), undefined, "settings-hello")}
        {recoveryKey && row("recovery", <><span id="settings-recovery-label">{t.recoveryKey.name}</span>{stateTag(recoveryKey.enabled ? "on" : "off")}</>,
          recoveryKey.enabled ? <>{t.recoveryKey.noteOn}<span className="settings-note-line">{t.recoveryKey.keyId}: <span className="mono">{recoveryKey.keyId}</span></span></> : t.recoveryKey.noteOff,
          (recoveryKey.enabled ? ["reissue", "disable"] as const : ["enable"] as const).map((purpose) =>
            <button key={purpose} className={`btn btn--small${purpose === "disable" ? " settings-disable" : ""}`} type="button"
              onClick={() => onRecoveryKey(purpose)}>{t.recoveryKey.actions[purpose]}</button>), undefined, "settings-recovery-key")}
      </div>}
      <div className="settings-card">
        {switchRow("drag", t.settings.dragPassword, desktopNote(t.settings.dragPasswordNote), dragPassword, desktop === null, (allowed) => void changeDrag(allowed),
          <>{desktop && dragPassword && warning(t.settings.dragPasswordWarning)}{problemOf("drag")}</>)}
      </div>
    </>,
    display: () => <div className="settings-card">
      {row("language", <label id="settings-language-label" htmlFor="settings-language">{t.settings.language}</label>, t.settings.languageNote,
        <select className="settings-select" id="settings-language" value={languageChoice} disabled={language === null}
          onChange={(event) => changeLanguage(event.target.value as LanguageSetting)} aria-describedby="settings-language-note">
          {language === null && <option value="" disabled>{t.common.loading}</option>}
          <option value="auto">{t.settings.languageAuto(LANGUAGE_NAMES[language?.system ?? "ja"])}</option>
          <option value="ja" lang="ja">{LANGUAGE_NAMES.ja}</option>
          <option value="en" lang="en">{LANGUAGE_NAMES.en}</option>
        </select>, problemOf("language"))}
      {row("design", <span id="settings-design-label">{t.settings.design}</span>, t.settings.designNote,
        <span className="segmented settings-design">{DESIGNS.map((mode) => <button key={mode} type="button" aria-pressed={designMode === mode}
          onClick={() => changeDesign(mode)}>{t.settings.designs[mode]}</button>)}</span>, problemOf("design"))}
    </div>,
    window: () => <>
      <div className="settings-card">
        {/* What the key does, then what it never does: the second sentence is the security boundary. */}
        {row("hotkey", <span id="settings-hotkey-label">{t.settings.hotkey}</span>, <>{t.settings.hotkeyNote}{t.common.sentenceGap}{t.settings.hotkeyNoteLocked}</>,
          <span className="settings-shortcut">
            <button className={`shortcut-recorder${recording ? " shortcut-recorder--recording" : hotkey !== null && shortcut === null ? " shortcut-recorder--empty" : ""}`} type="button"
              aria-labelledby="settings-hotkey-label settings-hotkey-value" aria-describedby="settings-hotkey-note" aria-pressed={recording}
              disabled={hotkey === null} onClick={() => { setRecording(!recording); setKeyProblem(null); }}
              onKeyDown={record} onBlur={() => setRecording(false)}>
              <span id="settings-hotkey-value">{hotkey === null ? (hotkeyLoadFailed ? t.settings.loadFailed : t.common.loading) : recording ? t.settings.recording : shortcut ?? t.settings.none}</span>
            </button>
            <button className="icon-btn settings-shortcut-clear" type="button" aria-label={t.settings.clear} data-tooltip={t.settings.clear}
              disabled={hotkey === null || shortcut === null} onClick={() => changeHotkey(null)}><CloseIcon /></button>
          </span>,
          <>{keyProblem && <p className="settings-error" role="alert"><WarningIcon /><span>{errorText({ code: keyProblem }, "")}</span></p>}
            {hotkey?.shortcut && !hotkey.registered && shortcut === hotkey.shortcut && warning(t.settings.hotkeyRefused(errorText({ code: hotkey.error }, t.settings.hotkeyFailed)))}
            {problemOf("hotkey")}</>, "settings-hotkey")}
        {/* Without a key nothing summons the window, so this waits for one. */}
        {switchRow("compact", t.settings.summonCompact, hotkey !== null && shortcut === null ? t.settings.summonCompactNeedsKey : "", summonCompact, hotkey === null || shortcut === null, changeSummonCompact, problemOf("compact"))}
      </div>
      <div className="settings-card">
        {switchRow("tray", t.settings.tray, desktopNote(t.settings.trayNote), closeToTray, desktop === null,
          (on) => changeTray("tray", on, { closeToTray: on }, (state) => ({ text: () => state.closeToTray ? t.settings.trayOn : t.settings.trayOff })), problemOf("tray"))}
        {switchRow("notice", t.settings.notice, t.settings.noticeNote, trayNotice, desktop === null || !closeToTray,
          (on) => changeTray("notice", on, { trayNotice: on }, (state) => ({ text: () => state.trayNotice ? t.settings.noticeOn : t.settings.noticeOff })), problemOf("notice"))}
      </div>
      <div className="settings-card">
        {switchRow("autostart", t.settings.autostart, desktop && !desktop.autostart.available ? t.settings.autostartUnavailable : t.settings.autostartNote,
          autostart, !desktop?.autostart.available,
          (on) => changeTray("autostart", on, { autostart: on }, ({ autostart: { enabled, blocked } }) => enabled && blocked
            ? { text: () => t.settings.autostartBlocked, warn: true } : { text: () => enabled ? t.settings.autostartOn : t.settings.autostartOff }),
          <>{desktop?.autostart.blocked && autostart && warning(t.settings.autostartBlocked)}{problemOf("autostart")}</>)}
      </div>
    </>
  };

  return <dialog className="vault-tool-dialog settings-dialog" ref={dialogRef} aria-labelledby="settings-title"
    onClose={closed}
    // Escape first ends the recording of a key, then closes the dialog.
    onCancel={(event) => { if (recording) { event.preventDefault(); setRecording(false); setKeyProblem(null); } }}>
    <div className="settings-nav">
      <h2 id="settings-title">{t.settings.title}</h2>
      <div className="settings-tabs" role="tablist" aria-orientation={window.matchMedia("(max-width: 640px)").matches ? "horizontal" : "vertical"} aria-labelledby="settings-title" onKeyDown={moveBetweenTabs}>
        {CATEGORIES.map(([name, CategoryIcon]) => <button key={name} type="button" role="tab" id={`settings-tab-${name}`} className="settings-tab" ref={(node) => { tabs.current[name] = node; }}
          aria-selected={category === name} aria-controls="settings-panel" tabIndex={category === name ? 0 : -1} onClick={() => choose(name)}><CategoryIcon />{t.settings.categories[name]}
          {hasProblem(name) && <span className="settings-tab-problem" role="img" aria-label={t.settings.notSaved} title={t.settings.notSaved}><WarningIcon /></span>}</button>)}
      </div>
    </div>
    <div className="settings-pane">
      <header className="vault-tool-heading settings-heading">
        <h3 aria-hidden="true">{t.settings.categories[category]}</h3>
        <button className="icon-btn" type="button" aria-label={t.common.close} data-tooltip={t.common.close} onClick={() => dialogRef.current?.close()}><CloseIcon /></button>
      </header>
      {/* The key makes each category start from its top. */}
      <div className="dialog-body settings-body" key={category} id="settings-panel" role="tabpanel" aria-labelledby={`settings-tab-${category}`}>{panels[category]()}</div>
      <footer className="settings-status" role="status">
        {notice && <span className={notice.warn ? "settings-said settings-said--warn" : "settings-said"}>{notice.warn ? <WarningIcon /> : <CheckIcon />}{notice.text()}</span>}
        {Object.keys(problems).length ? <span className="settings-said settings-said--failed"><WarningIcon />{t.settings.notSaved}</span> : !notice && <span>{t.settings.savedAtOnce}</span>}
      </footer>
    </div>
  </dialog>;
}
