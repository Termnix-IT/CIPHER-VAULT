import { useEffect, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { AUTO_LOCK_MINUTES, type AutoLockMinutes, type DesktopSettingsState, type GlobalShortcutState, type LanguageSetting, type LanguageState, type RecoveryKeyState, type WindowsHelloAvailability, type WindowsHelloState } from "@password-manager/shared/types";
import { fetchVaultStatus, getDesktopSettings, getGlobalShortcut, getHelloAvailability, setAutoLock, setDesktopSettings, setGlobalShortcut, setPasswordDrag } from "../lib/api";
import { showModalDialog } from "../lib/modal";
import { globalShortcutOf, type ShortcutProblem } from "../lib/shortcuts";
import { errorText, LANGUAGE_NAMES, t, type LiveText } from "../lib/i18n";
import { CloseIcon, WarningIcon } from "./Icons";
import type { RecoveryKeyPurpose } from "./RecoveryKeyDialog";
import type { WindowsHelloPurpose } from "./WindowsHelloDialog";

const OFF = "off";
/** What is saved on its own, so a failure can name what took effect. */
type Part = "autoLockPart" | "dragPart" | "hotkeyPart" | "desktopPart" | "languagePart";

type SettingsDialogProps = {
  open: boolean;
  autoLockMinutes: AutoLockMinutes | undefined;
  onClose: () => void;
  onSaved: (message: LiveText) => void;
  /** null until the desktop has answered. */
  language: LanguageState | null;
  onLanguageChange: (setting: LanguageSetting) => Promise<void>;
  /** The saved settings, for what the rest of the screen shows by them. */
  onDesktopSettings: (settings: DesktopSettingsState) => void;
  recoveryKey: RecoveryKeyState | undefined;
  /** Opens the dialog that enables, reissues or disables the recovery key. It is not part of what Save saves. */
  onRecoveryKey: (purpose: RecoveryKeyPurpose) => void;
  hello: WindowsHelloState | undefined;
  /** The same for unlocking with Windows Hello. */
  onHello: (purpose: WindowsHelloPurpose) => void;
};

/**
 * The app's settings, in three parts: how the vault is unlocked and recovered (Windows Hello and the recovery key,
 * which change at once through their own dialogs), how it is protected (the auto-lock time, saved beside the vault
 * so it applies before unlocking too, and dragging passwords), and how the app behaves (the language, the call-up
 * shortcut, which works while other apps are in use (apps/desktop/src/global_hotkey.rs), the tray and the start at
 * sign-in (apps/desktop/src/tray.rs, autostart.rs)). Only the last two are saved by Save.
 */
export function SettingsDialog({ open, autoLockMinutes, onClose, onSaved, language, onLanguageChange, onDesktopSettings, recoveryKey, onRecoveryKey, hello, onHello }: SettingsDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const bodyRef = useRef<HTMLDivElement>(null);
  const current = autoLockMinutes === undefined ? "" : autoLockMinutes === null ? OFF : String(autoLockMinutes);
  const [choice, setChoice] = useState(current);
  const [hotkey, setHotkey] = useState<GlobalShortcutState | null>(null);
  const [shortcut, setShortcut] = useState<string | null>(null);
  const [summonCompact, setSummonCompact] = useState(true);
  const [recording, setRecording] = useState(false);
  const [keyProblem, setKeyProblem] = useState<ShortcutProblem | null>(null);
  const [loadFailed, setLoadFailed] = useState(false);
  const [availability, setAvailability] = useState<WindowsHelloAvailability | null>(null);
  const [desktop, setDesktop] = useState<DesktopSettingsState | null>(null);
  const [desktopLoadFailed, setDesktopLoadFailed] = useState(false);
  const [closeToTray, setCloseToTray] = useState(true);
  const [trayNotice, setTrayNotice] = useState(true);
  const [autostart, setAutostart] = useState(false);
  const [dragPassword, setDragPassword] = useState(false);
  const currentLanguageSetting = language?.setting ?? "";
  const [languageChoice, setLanguageChoice] = useState<LanguageSetting | "">(currentLanguageSetting);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  // Each opening reads the key again; an answer for an earlier opening is dropped.
  const opening = useRef(0);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open && !dialog.open) {
      setChoice(current); setLanguageChoice(currentLanguageSetting); setError(""); setKeyProblem(null); setRecording(false); setHotkey(null); setLoadFailed(false);
      setDesktop(null); setDesktopLoadFailed(false);
      const reading = ++opening.current;
      // Read on every opening, because the user may have set up Windows Hello meanwhile.
      setAvailability(null);
      void getHelloAvailability().catch((): WindowsHelloAvailability => ({ available: false, reason: "notSetUp" }))
        .then((state) => { if (reading === opening.current) setAvailability(state); });
      void getDesktopSettings().then((state) => {
        if (reading !== opening.current) return;
        setDesktop(state); setCloseToTray(state.closeToTray); setTrayNotice(state.trayNotice); setAutostart(state.autostart.enabled); setDragPassword(state.dragPassword);
      }, () => { if (reading === opening.current) setDesktopLoadFailed(true); });
      void getGlobalShortcut().then((state) => {
        if (reading !== opening.current) return;
        setHotkey(state); setShortcut(state.shortcut); setSummonCompact(state.summonCompact);
      }, () => { if (reading === opening.current) setLoadFailed(true); });
      showModalDialog(dialog);
      // The dialog element stays mounted with the last scroll, so each opening starts again from the first
      // section; a hidden body cannot scroll, so this comes once it is shown.
      bodyRef.current?.scrollTo(0, 0);
    } else if (!open && dialog.open) { opening.current++; dialog.close(); }
  }, [open]);

  const autoLockChanged = Boolean(choice) && choice !== current;
  const hotkeyChanged = hotkey !== null && (shortcut !== hotkey.shortcut || summonCompact !== hotkey.summonCompact);
  const desktopChanged = desktop !== null &&
    (closeToTray !== desktop.closeToTray || trayNotice !== desktop.trayNotice || autostart !== desktop.autostart.enabled);
  const dragChanged = desktop !== null && dragPassword !== desktop.dragPassword;
  const languageChanged = languageChoice !== "" && languageChoice !== currentLanguageSetting;
  const changed = autoLockChanged || dragChanged || hotkeyChanged || desktopChanged || languageChanged;

  async function save() {
    if (!changed) return;
    setSaving(true); setError("");
    // Read once everything is saved, so they are in the language chosen here.
    const messages: LiveText[] = [];
    // What has been saved so far, and what is being saved, so a failure can say which part took effect.
    const saved: Part[] = [];
    let part: Part = "autoLockPart";
    try {
      if (autoLockChanged) {
        const minutes = choice === OFF ? null : Number(choice) as Exclude<AutoLockMinutes, null>;
        await setAutoLock({ autoLockMinutes: minutes });
        await fetchVaultStatus().catch(() => undefined);
        messages.push(() => minutes === null ? t.settings.autoLockOff : t.settings.autoLockOn(minutes));
        saved.push(part);
      }
      if (dragChanged) {
        part = "dragPart";
        const state = await setPasswordDrag(dragPassword);
        setDesktop(state); onDesktopSettings(state);
        messages.push(() => state.dragPassword ? t.settings.dragOn : t.settings.dragOff);
        saved.push(part);
      }
      if (hotkeyChanged) {
        part = "hotkeyPart";
        const state = await setGlobalShortcut({ shortcut, summonCompact });
        setHotkey(state);
        messages.push(() => state.shortcut ? t.settings.hotkeyOn(state.shortcut) : t.settings.hotkeyOff);
        saved.push(part);
      }
      if (desktopChanged) {
        part = "desktopPart";
        const state = await setDesktopSettings({ closeToTray, trayNotice, autostart });
        setDesktop(state); onDesktopSettings(state);
        messages.push(() => state.closeToTray ? t.settings.trayOn : t.settings.trayOff);
        if (autostart !== desktop.autostart.enabled) messages.push(() => state.autostart.enabled ? t.settings.autostartOn : t.settings.autostartOff);
        saved.push(part);
      }
      if (languageChanged) {
        part = "languagePart";
        await onLanguageChange(languageChoice);
        messages.push(() => t.settings.languageSaved);
        saved.push(part);
      }
      dialogRef.current?.close();
      onSaved(() => t.settings.joinNotices(messages.map((message) => message())));
    } catch (reason) {
      const message = errorText(reason, t.settings.saveFailed);
      // An earlier part may already be saved when a later one is not; say which parts took effect.
      setError(saved.length ? t.settings.partlySaved(saved.map((name) => t.settings[name]), t.settings[part], message) : message);
    } finally { setSaving(false); }
  }

  function record(event: ReactKeyboardEvent) {
    if (!recording) return;
    // Tab leaves the button as usual, and a key typed into the input method is not a shortcut.
    if (event.key === "Tab" && !event.ctrlKey && !event.altKey) { setRecording(false); setKeyProblem(null); return; }
    if (event.nativeEvent.isComposing || event.keyCode === 229) return;
    // The other keys are read here only: the dialog's own Escape and the app's shortcuts never see them.
    event.preventDefault(); event.stopPropagation();
    if (event.key === "Escape" && !event.ctrlKey && !event.altKey && !event.shiftKey) { setRecording(false); setKeyProblem(null); return; }
    if (event.repeat) return;
    const named = globalShortcutOf(event.nativeEvent);
    if (!named) return;
    if ("problem" in named) { setKeyProblem(named.problem); return; }
    setShortcut(named.text); setKeyProblem(null); setRecording(false);
  }

  const busyDesktop = saving || desktop === null;

  return <dialog className="vault-tool-dialog settings-dialog" ref={dialogRef} aria-labelledby="settings-title"
    // What was read is dropped on closing, so the next opening never shows, enabled, the values of the last one.
    onClose={() => { setDesktop(null); setHotkey(null); onClose(); }}
    onCancel={(event) => { if (saving || recording) event.preventDefault(); }}>
    <header className="vault-tool-heading settings-heading">
      <h2 id="settings-title">{t.settings.title}</h2>
      <button className="icon-btn" type="button" aria-label={t.common.close} data-tooltip={t.common.close} disabled={saving} onClick={() => dialogRef.current?.close()}><CloseIcon /></button>
    </header>
    <form className="settings-form" onSubmit={(event) => { event.preventDefault(); void save(); }}>
      <div className="dialog-body settings-body" ref={bodyRef}>
        {/* Windows Hello and the recovery key change at once through their own dialogs, so they sit apart from what Save saves. */}
        {(hello || recoveryKey) && <section className="settings-section" aria-labelledby="settings-access" aria-describedby="settings-access-tag">
          <div className="settings-section-head">
            <h3 className="settings-section-title" id="settings-access">{t.settings.access}</h3>
            <span className="settings-tag" id="settings-access-tag">{t.settings.noSaveNeeded}</span>
          </div>
          <div className="settings-cards">
            {hello && <div className="settings-row settings-card settings-hello" role="group" aria-labelledby="settings-hello-label" aria-describedby="settings-hello-note">
              <span className="settings-row-text">
                <span className="settings-row-label" id="settings-hello-label">{t.hello.name}</span>
                <span className="settings-row-note" id="settings-hello-note">
                  <span className="settings-note-line">{hello.state === "on" ? t.hello.stateOn(hello.maxAgeHours) : hello.state === "invalid" ? t.hello.stateInvalid : availability?.available === false ? t.hello.stateUnavailable : t.hello.stateOff}</span>
                  <span className="settings-note-line">{availability?.available === false ? t.hello.unavailable[availability.reason] : t.hello.note}</span>
                </span>
              </span>
              <span className="settings-row-actions">
                {(hello.state === "on" ? ["change", "disable"] as const : hello.state === "invalid" ? ["enable", "disable"] as const : ["enable"] as const).map((purpose) =>
                  <button key={purpose} className={`btn btn--small${purpose === "disable" ? " btn--quiet-danger" : ""}`} type="button"
                    disabled={saving || (purpose === "enable" && !availability?.available)} onClick={() => onHello(purpose)}>{t.hello.actions[purpose]}</button>)}
              </span>
            </div>}
            {recoveryKey && <div className="settings-row settings-card settings-recovery-key" role="group" aria-labelledby="settings-recovery-label" aria-describedby="settings-recovery-note">
              <span className="settings-row-text">
                <span className="settings-row-label" id="settings-recovery-label">{t.recoveryKey.name}</span>
                <span className="settings-row-note" id="settings-recovery-note">
                  <span className="settings-note-line">{recoveryKey.enabled ? t.recoveryKey.stateOn(recoveryKey.keyId ?? "") : t.recoveryKey.stateOff}</span>
                  <span className="settings-note-line">{recoveryKey.enabled ? t.recoveryKey.noteOn : t.recoveryKey.noteOff}</span>
                </span>
              </span>
              <span className="settings-row-actions">
                {(recoveryKey.enabled ? ["reissue", "disable"] as const : ["enable"] as const).map((purpose) =>
                  <button key={purpose} className={`btn btn--small${purpose === "disable" ? " btn--quiet-danger" : ""}`} type="button" disabled={saving}
                    onClick={() => onRecoveryKey(purpose)}>{t.recoveryKey.actions[purpose]}</button>)}
              </span>
            </div>}
          </div>
        </section>}

        <section className="settings-section" aria-labelledby="settings-protection">
          <h3 className="settings-section-title" id="settings-protection">{t.settings.protection}</h3>
          <div className="settings-row">
            <span className="settings-row-text">
              <label className="settings-row-label" htmlFor="settings-auto-lock">{t.settings.autoLock}</label>
              <span className="settings-row-note" id="settings-auto-lock-note">{t.settings.autoLockNote}</span>
            </span>
            <select className="settings-select" id="settings-auto-lock" value={choice} disabled={saving} onChange={(event) => setChoice(event.target.value)}
              aria-describedby="settings-auto-lock-note">
              {choice === "" && <option value="" disabled>{t.common.loading}</option>}
              {AUTO_LOCK_MINUTES.map((minutes) => <option key={minutes} value={minutes}>{t.settings.afterIdle(minutes, minutes === 15)}</option>)}
              <option value={OFF}>{t.settings.off}</option>
            </select>
          </div>
          {choice === OFF && <div className="settings-warning" role="alert">
            <WarningIcon />
            <p><strong>{t.settings.offWarning}</strong>{t.common.sentenceGap}{t.settings.offWarningNote}</p>
          </div>}
          <label className="settings-row">
            <span className="settings-row-text">
              <span className="settings-row-label" id="settings-drag-label">{t.settings.dragPassword}</span>
              <span className="settings-row-note" id="settings-drag-note">{desktop === null && desktopLoadFailed ? t.settings.loadFailed : t.settings.dragPasswordNote}</span>
            </span>
            <input className="settings-switch" type="checkbox" role="switch" checked={dragPassword} disabled={busyDesktop}
              onChange={(event) => setDragPassword(event.target.checked)} aria-labelledby="settings-drag-label" aria-describedby="settings-drag-note" />
          </label>
          {dragPassword && desktop !== null && <div className="settings-warning" role="alert">
            <WarningIcon />
            <p><strong>{t.settings.dragPasswordWarning}</strong>{t.common.sentenceGap}{t.settings.dragPasswordWarningNote}</p>
          </div>}
        </section>

        <section className="settings-section" aria-labelledby="settings-app">
          <h3 className="settings-section-title" id="settings-app">{t.settings.app}</h3>
          <div className="settings-row">
            <span className="settings-row-text">
              <label className="settings-row-label" htmlFor="settings-language">{t.settings.language}</label>
              <span className="settings-row-note" id="settings-language-note">{t.settings.languageNote}</span>
            </span>
            <select className="settings-select" id="settings-language" value={languageChoice} disabled={saving || language === null}
              onChange={(event) => setLanguageChoice(event.target.value as LanguageSetting)} aria-describedby="settings-language-note">
              {language === null && <option value="" disabled>{t.common.loading}</option>}
              <option value="auto">{t.settings.languageAuto(LANGUAGE_NAMES[language?.system ?? "ja"])}</option>
              <option value="ja" lang="ja">{LANGUAGE_NAMES.ja}</option>
              <option value="en" lang="en">{LANGUAGE_NAMES.en}</option>
            </select>
          </div>
          <div className="settings-row">
            <span className="settings-row-text">
              <span className="settings-row-label" id="settings-hotkey-label">{t.settings.hotkey}</span>
              {/* What the key does, then what it never does: the second sentence is the security boundary. */}
              <span className="settings-row-note" id="settings-hotkey-note">{t.settings.hotkeyNote}{t.common.sentenceGap}{t.settings.hotkeyNoteLocked}</span>
            </span>
            <span className="settings-shortcut">
              <button className={`shortcut-recorder${recording ? " shortcut-recorder--recording" : hotkey !== null && shortcut === null ? " shortcut-recorder--empty" : ""}`} type="button"
                aria-labelledby="settings-hotkey-label settings-hotkey-value" aria-describedby="settings-hotkey-note" aria-pressed={recording}
                disabled={saving || hotkey === null} onClick={() => { setRecording(!recording); setKeyProblem(null); }}
                onKeyDown={record} onBlur={() => setRecording(false)}>
                <span id="settings-hotkey-value">{hotkey === null ? (loadFailed ? t.settings.loadFailed : t.common.loading) : recording ? t.settings.recording : shortcut ?? t.settings.none}</span>
              </button>
              <button className="icon-btn settings-shortcut-clear" type="button" aria-label={t.settings.clear} data-tooltip={t.settings.clear}
                disabled={saving || hotkey === null || shortcut === null} onClick={() => { setShortcut(null); setKeyProblem(null); }}><CloseIcon /></button>
            </span>
          </div>
          {keyProblem && <p className="settings-error" role="alert">{errorText({ code: keyProblem }, "")}</p>}
          {hotkey && hotkey.shortcut && !hotkey.registered && shortcut === hotkey.shortcut && <div className="settings-warning" role="alert">
            <WarningIcon />
            <p>{t.settings.hotkeyRefused(errorText({ code: hotkey.error }, t.settings.hotkeyFailed))}</p>
          </div>}
          {/* Set a little in, under the setting it follows; without a key nothing summons the window, so it waits for one. */}
          <label className="settings-row settings-row--sub">
            <span className="settings-row-text">
              <span className="settings-row-label" id="settings-compact-label">{t.settings.summonCompact}</span>
            </span>
            <input className="settings-switch" type="checkbox" role="switch" checked={summonCompact} disabled={saving || hotkey === null || shortcut === null}
              onChange={(event) => setSummonCompact(event.target.checked)} aria-labelledby="settings-compact-label" />
          </label>
          <label className="settings-row">
            <span className="settings-row-text">
              <span className="settings-row-label" id="settings-tray-label">{t.settings.tray}</span>
              <span className="settings-row-note" id="settings-tray-note">
                {desktop === null && desktopLoadFailed ? t.settings.loadFailed : t.settings.trayNote}
              </span>
            </span>
            <input className="settings-switch" type="checkbox" role="switch" checked={closeToTray} disabled={busyDesktop}
              onChange={(event) => setCloseToTray(event.target.checked)} aria-labelledby="settings-tray-label" aria-describedby="settings-tray-note" />
          </label>
          <label className="settings-row settings-row--sub">
            <span className="settings-row-text">
              <span className="settings-row-label" id="settings-notice-label">{t.settings.notice}</span>
              <span className="settings-row-note" id="settings-notice-note">{t.settings.noticeNote}</span>
            </span>
            <input className="settings-switch" type="checkbox" role="switch" checked={trayNotice} disabled={busyDesktop || !closeToTray}
              onChange={(event) => setTrayNotice(event.target.checked)} aria-labelledby="settings-notice-label" aria-describedby="settings-notice-note" />
          </label>
          <label className="settings-row">
            <span className="settings-row-text">
              <span className="settings-row-label" id="settings-autostart-label">{t.settings.autostart}</span>
              <span className="settings-row-note" id="settings-autostart-note">
                {desktop && !desktop.autostart.available ? t.settings.autostartUnavailable : t.settings.autostartNote}
              </span>
            </span>
            <input className="settings-switch" type="checkbox" role="switch" checked={autostart} disabled={saving || desktop === null || !desktop.autostart.available}
              onChange={(event) => setAutostart(event.target.checked)} aria-labelledby="settings-autostart-label" aria-describedby="settings-autostart-note" />
          </label>
          {desktop?.autostart.blocked && autostart && <div className="settings-warning" role="alert">
            <WarningIcon />
            <p>{t.settings.autostartBlocked}</p>
          </div>}
        </section>
        {error && <p className="settings-error" role="alert">{error}</p>}
      </div>
      <footer className="dialog-footer dialog-footer--split settings-footer">
        <span className="dialog-footer-meta">{changed && !saving ? t.settings.unsaved : ""}</span>
        <span className="dialog-actions">
          <button className="btn" type="button" disabled={saving} onClick={() => dialogRef.current?.close()}>{t.common.cancel}</button>
          <button className="btn btn--primary" type="submit" disabled={saving || recording || !changed}>{saving ? t.settings.saving : t.common.save}</button>
        </span>
      </footer>
    </form>
  </dialog>;
}
