import { useEffect, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { AUTO_LOCK_MINUTES, type AutoLockMinutes, type DesktopSettingsState, type GlobalShortcutState } from "@password-manager/shared/types";
import { fetchVaultStatus, getDesktopSettings, getGlobalShortcut, setAutoLock, setDesktopSettings, setGlobalShortcut } from "../lib/api";
import { showModalDialog } from "../lib/modal";
import { globalShortcutOf } from "../lib/shortcuts";
import { CloseIcon } from "./Icons";

const OFF = "off";

/** "5分" or "1時間", as the menus and the lock notice say it. */
export function autoLockText(minutes: number) {
  return minutes >= 60 && minutes % 60 === 0 ? `${minutes / 60}時間` : `${minutes}分`;
}

type SettingsDialogProps = {
  open: boolean;
  autoLockMinutes: AutoLockMinutes | undefined;
  onClose: () => void;
  onSaved: (message: string) => void;
  /** The saved tray settings, so the title bar names what its close button does. */
  onDesktopSettings: (settings: DesktopSettingsState) => void;
};

/**
 * The app's settings: the auto-lock time, saved beside the vault so it applies before unlocking too,
 * the call-up shortcut, which works while other apps are in use (apps/desktop/src/global_hotkey.rs), and
 * the tray and the start at sign-in (apps/desktop/src/tray.rs, autostart.rs).
 */
export function SettingsDialog({ open, autoLockMinutes, onClose, onSaved, onDesktopSettings }: SettingsDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const current = autoLockMinutes === undefined ? "" : autoLockMinutes === null ? OFF : String(autoLockMinutes);
  const [choice, setChoice] = useState(current);
  const [hotkey, setHotkey] = useState<GlobalShortcutState | null>(null);
  const [shortcut, setShortcut] = useState<string | null>(null);
  const [summonCompact, setSummonCompact] = useState(true);
  const [recording, setRecording] = useState(false);
  const [keyProblem, setKeyProblem] = useState("");
  const [loadFailed, setLoadFailed] = useState(false);
  const [desktop, setDesktop] = useState<DesktopSettingsState | null>(null);
  const [desktopLoadFailed, setDesktopLoadFailed] = useState(false);
  const [closeToTray, setCloseToTray] = useState(true);
  const [trayNotice, setTrayNotice] = useState(true);
  const [autostart, setAutostart] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  // Each opening reads the key again; an answer for an earlier opening is dropped.
  const opening = useRef(0);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open && !dialog.open) {
      setChoice(current); setError(""); setKeyProblem(""); setRecording(false); setHotkey(null); setLoadFailed(false);
      setDesktop(null); setDesktopLoadFailed(false);
      const reading = ++opening.current;
      void getDesktopSettings().then((state) => {
        if (reading !== opening.current) return;
        setDesktop(state); setCloseToTray(state.closeToTray); setTrayNotice(state.trayNotice); setAutostart(state.autostart.enabled);
      }, () => { if (reading === opening.current) setDesktopLoadFailed(true); });
      void getGlobalShortcut().then((state) => {
        if (reading !== opening.current) return;
        setHotkey(state); setShortcut(state.shortcut); setSummonCompact(state.summonCompact);
      }, () => { if (reading === opening.current) setLoadFailed(true); });
      showModalDialog(dialog);
    } else if (!open && dialog.open) { opening.current++; dialog.close(); }
  }, [open]);

  const autoLockChanged = Boolean(choice) && choice !== current;
  const hotkeyChanged = hotkey !== null && (shortcut !== hotkey.shortcut || summonCompact !== hotkey.summonCompact);
  const desktopChanged = desktop !== null &&
    (closeToTray !== desktop.closeToTray || trayNotice !== desktop.trayNotice || autostart !== desktop.autostart.enabled);
  const changed = autoLockChanged || hotkeyChanged || desktopChanged;

  async function save() {
    if (!changed) return;
    setSaving(true); setError("");
    const messages: string[] = [];
    // What has been saved so far, and what is being saved, so a failure can say which part took effect.
    const saved: string[] = [];
    let part = "自動ロックの時間";
    try {
      if (autoLockChanged) {
        const minutes = choice === OFF ? null : Number(choice) as Exclude<AutoLockMinutes, null>;
        await setAutoLock({ autoLockMinutes: minutes });
        await fetchVaultStatus().catch(() => undefined);
        messages.push(minutes === null ? "時間による自動ロックを無効にしました" : `${autoLockText(minutes)}操作がないとロックします`);
        saved.push(part);
      }
      if (hotkeyChanged) {
        part = "呼び出しキー";
        const state = await setGlobalShortcut({ shortcut, summonCompact });
        setHotkey(state);
        messages.push(state.shortcut ? `${state.shortcut}で呼び出せます` : "呼び出しキーを「なし」にしました");
        saved.push(part);
      }
      if (desktopChanged) {
        part = "タスクトレイと起動の設定";
        const state = await setDesktopSettings({ closeToTray, trayNotice, autostart });
        setDesktop(state); onDesktopSettings(state);
        messages.push(state.closeToTray ? "ウィンドウを閉じるとタスクトレイに格納します" : "ウィンドウを閉じるとアプリを終了します");
        if (autostart !== desktop.autostart.enabled) messages.push(state.autostart.enabled ? "サインイン時に起動します" : "サインイン時には起動しません");
        saved.push(part);
      }
      dialogRef.current?.close();
      onSaved(messages.join("。"));
    } catch (reason) {
      const message = reason instanceof Error ? reason.message : "設定を保存できませんでした";
      // An earlier part may already be saved when a later one is not; say which parts took effect.
      // The reason ends the sentence, with one 。 even if it brings its own.
      const sentence = message.endsWith("。") ? message : `${message}。`;
      setError(saved.length ? `${saved.join("と")}は保存しましたが、${part}は保存できませんでした。${sentence}` : message);
    } finally { setSaving(false); }
  }

  function record(event: ReactKeyboardEvent) {
    if (!recording) return;
    // Tab leaves the button as usual, and a key typed into the input method is not a shortcut.
    if (event.key === "Tab" && !event.ctrlKey && !event.altKey) { setRecording(false); setKeyProblem(""); return; }
    if (event.nativeEvent.isComposing || event.keyCode === 229) return;
    // The other keys are read here only: the dialog's own Escape and the app's shortcuts never see them.
    event.preventDefault(); event.stopPropagation();
    if (event.key === "Escape" && !event.ctrlKey && !event.altKey && !event.shiftKey) { setRecording(false); setKeyProblem(""); return; }
    if (event.repeat) return;
    const named = globalShortcutOf(event.nativeEvent);
    if (!named) return;
    if ("problem" in named) { setKeyProblem(named.problem); return; }
    setShortcut(named.text); setKeyProblem(""); setRecording(false);
  }

  return <dialog className="vault-tool-dialog settings-dialog" ref={dialogRef} aria-labelledby="settings-title" onClose={onClose}
    onCancel={(event) => { if (saving || recording) event.preventDefault(); }}>
    <header className="vault-tool-heading">
      <h2 id="settings-title">設定</h2>
      <button className="icon-btn" type="button" aria-label="閉じる" data-tooltip="閉じる" disabled={saving} onClick={() => dialogRef.current?.close()}><CloseIcon /></button>
    </header>
    <form className="settings-form" onSubmit={(event) => { event.preventDefault(); void save(); }}>
      <div className="dialog-body settings-body">
      <label className="settings-field">
        <span className="settings-label">自動ロック</span>
        <select value={choice} disabled={saving} onChange={(event) => setChoice(event.target.value)} aria-describedby="settings-auto-lock-note">
          {choice === "" && <option value="" disabled>読み込み中…</option>}
          {AUTO_LOCK_MINUTES.map((minutes) => <option key={minutes} value={minutes}>{autoLockText(minutes)}操作がないとき{minutes === 15 ? "（おすすめ）" : ""}</option>)}
          <option value={OFF}>無効</option>
        </select>
      </label>
      <p className="vault-tool-note" id="settings-auto-lock-note">
        パソコンの画面ロック・スリープ・アプリの終了では、この設定にかかわらずロックします。
      </p>
      {choice === OFF && <p className="settings-warning" role="alert">
        無効にすると、操作しないまま席を離れても保管庫は開いたままになります。離れるときはロック（Ctrl+L）か、パソコンの画面ロックを使ってください。
      </p>}
      <div className="settings-field settings-field--section">
        <span className="settings-label" id="settings-hotkey-label">呼び出しキー</span>
        <div className="settings-shortcut">
          <button className={`shortcut-recorder ${recording ? "shortcut-recorder--recording" : ""}`} type="button"
            aria-labelledby="settings-hotkey-label settings-hotkey-value" aria-describedby="settings-hotkey-note" aria-pressed={recording}
            disabled={saving || hotkey === null} onClick={() => { setRecording(!recording); setKeyProblem(""); }}
            onKeyDown={record} onBlur={() => setRecording(false)}>
            <span id="settings-hotkey-value">{hotkey === null ? (loadFailed ? "読み込めませんでした" : "読み込み中…") : recording ? "キーを押してください（Escで中止）" : shortcut ?? "なし"}</span>
          </button>
          <button className="btn btn--small" type="button" disabled={saving || hotkey === null || shortcut === null} onClick={() => { setShortcut(null); setKeyProblem(""); }}>なしにする</button>
        </div>
      </div>
      <label className="settings-check">
        <input type="checkbox" checked={summonCompact} disabled={saving || hotkey === null} onChange={(event) => setSummonCompact(event.target.checked)} />
        呼び出したときはコンパクト表示で開く
      </label>
      <p className="vault-tool-note" id="settings-hotkey-note">
        ほかのアプリを使っているときも、このキーを押すとCIPHER VAULTが手前に出て、検索欄にカーソルが移ります。もう一度押すと元のアプリへ戻ります。ロック中はロック画面を出すだけで、パスワードなどのコピーや表示はしません。
      </p>
      {keyProblem && <p className="form-error" role="alert">{keyProblem}</p>}
      {hotkey && hotkey.shortcut && !hotkey.registered && shortcut === hotkey.shortcut && <p className="settings-warning" role="alert">
        {hotkey.error ?? "呼び出しキーを登録できませんでした"}。別のキーを選んでください。
      </p>}
      <div className="settings-field settings-field--section">
        <span className="settings-label">タスクトレイ</span>
        <label className="settings-inline-check">
          <input type="checkbox" checked={closeToTray} disabled={saving || desktop === null} onChange={(event) => setCloseToTray(event.target.checked)}
            aria-describedby="settings-tray-note" />
          {desktop === null && desktopLoadFailed ? "読み込めませんでした" : "ウィンドウを閉じるときはタスクトレイに格納する"}
        </label>
      </div>
      <label className="settings-check">
        <input type="checkbox" checked={trayNotice} disabled={saving || desktop === null || !closeToTray} onChange={(event) => setTrayNotice(event.target.checked)} />
        格納したことを通知する（起動してから最初の1回だけ）
      </label>
      <label className="settings-check">
        <input type="checkbox" checked={autostart} disabled={saving || desktop === null || !desktop.autostart.available}
          onChange={(event) => setAutostart(event.target.checked)} aria-describedby="settings-autostart-note" />
        Windowsへのサインイン時に起動する
      </label>
      <p className="vault-tool-note" id="settings-tray-note">
        格納中も自動ロックは働きます。完全に終了するには、タスクトレイのアイコンを右クリックするか、「ツール」メニューを開いて、「アプリを終了」を選びます。
      </p>
      <p className="vault-tool-note" id="settings-autostart-note">
        {desktop && !desktop.autostart.available ? "試験用のデータフォルダを使っているため、サインイン時の起動は設定できません。" :
          "サインイン時は保管庫をロックしたままタスクトレイで起動し、ウィンドウは開きません。"}
      </p>
      {desktop?.autostart.blocked && autostart && <p className="settings-warning" role="alert">
        Windowsの設定（スタートアップアプリ）で無効になっているため、サインインしても起動しません。
      </p>}
      {error && <p className="form-error" role="alert">{error}</p>}
      </div>
      <footer className="dialog-footer">
        <button className="btn" type="button" disabled={saving} onClick={() => dialogRef.current?.close()}>キャンセル</button>
        <button className="btn btn--primary" type="submit" disabled={saving || recording || !changed}>{saving ? "保存しています…" : "保存"}</button>
      </footer>
    </form>
  </dialog>;
}
