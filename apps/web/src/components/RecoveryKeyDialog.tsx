import { useEffect, useRef, useState, type FormEvent } from "react";
import type { PreparedRecoveryKey } from "@password-manager/shared/types";
import { cancelRecoveryKey, confirmRecoveryKey, copyText, disableRecoveryKey, prepareRecoveryKey, saveRecoveryKey } from "../lib/api";
import { askConfirm } from "../lib/confirm";
import { errorText, t, type LiveText } from "../lib/i18n";
import { showModalDialog } from "../lib/modal";
import { PasswordInput } from "./FieldInput";
import { CheckIcon, CloseIcon, CopyIcon, DownloadIcon, WarningIcon } from "./Icons";
import { RecoveryKeyField } from "./RecoveryKeyField";

export type RecoveryKeyPurpose = "enable" | "reissue" | "disable";
type Step = "authorize" | "show" | "confirm" | "done";
/** What went wrong, kept as it came so its text follows the display language. */
type Failure = { cause: unknown; fallback: LiveText };

/**
 * Turns the recovery key on, reissues it or turns it off. Each starts with the master password; a new key
 * takes effect only once all of it has been entered again. App mounts this for one purpose and drops it
 * when the vault locks, so the key that is shown never outlives the session.
 */
export function RecoveryKeyDialog({ purpose, onClose }: { purpose: RecoveryKeyPurpose; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const alive = useRef(true), pending = useRef<string | null>(null);
  const [step, setStep] = useState<Step>("authorize");
  const [master, setMaster] = useState(""), [entered, setEntered] = useState("");
  const [prepared, setPrepared] = useState<PreparedRecoveryKey | null>(null);
  const [busy, setBusy] = useState(false), [failure, setFailure] = useState<Failure | null>(null), [notice, setNotice] = useState<LiveText | null>(null);
  const [done, setDone] = useState<LiveText | null>(null);
  const disabling = purpose === "disable";

  useEffect(() => {
    alive.current = true;
    const element = dialog.current, opener = document.activeElement;
    if (element) showModalDialog(element);
    return () => {
      alive.current = false;
      // A lock has already dropped the key on the other side; this is for the other ways out.
      if (pending.current) { void cancelRecoveryKey({ preparedId: pending.current }).catch(() => undefined); pending.current = null; }
      setTimeout(() => {
        if (document.activeElement !== document.body) return;
        // Turning the key on or off replaces the buttons, so the one that opened this may be gone.
        if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
        else document.querySelector<HTMLElement>(".settings-recovery-key button")?.focus();
      });
    };
  }, []);
  // Each step begins at its first control, and the one before it leaves nothing behind.
  useEffect(() => { dialog.current?.querySelector<HTMLElement>("[data-first]")?.focus(); }, [step]);

  async function perform(action: () => Promise<void>, fallback: LiveText) {
    if (busy) return;
    setBusy(true); setFailure(null); setNotice(null);
    try { await action(); }
    catch (cause) {
      if (!alive.current) return;
      // The key was replaced or dropped meanwhile, so only a new one can be confirmed.
      if ((cause as { code?: unknown } | null)?.code === "recoveryKeyExpired") { pending.current = null; setPrepared(null); setEntered(""); setStep("authorize"); }
      setFailure({ cause, fallback });
    } finally { if (alive.current) setBusy(false); }
  }

  function authorize(event: FormEvent) {
    event.preventDefault();
    const masterPassword = master;
    void perform(async () => {
      if (disabling) {
        await disableRecoveryKey({ masterPassword });
        if (!alive.current) return;
        setMaster(""); setDone(() => () => t.recoveryKey.doneDisabled); setStep("done");
        return;
      }
      const key = await prepareRecoveryKey({ masterPassword });
      if (!alive.current) { void cancelRecoveryKey({ preparedId: key.preparedId }).catch(() => undefined); return; }
      pending.current = key.preparedId;
      setMaster(""); setPrepared(key); setStep("show");
    }, () => t.recoveryKey.failed);
  }

  function confirm(event: FormEvent) {
    event.preventDefault();
    if (!prepared) return;
    const { preparedId, keyId } = prepared;
    void perform(async () => {
      await confirmRecoveryKey({ preparedId, recoveryKey: entered });
      pending.current = null;
      if (!alive.current) return;
      setPrepared(null); setEntered("");
      setDone(() => () => purpose === "reissue" ? t.recoveryKey.doneReissued(keyId) : t.recoveryKey.doneEnabled(keyId)); setStep("done");
    }, () => t.recoveryKey.failed);
  }

  function copy() {
    if (!prepared) return;
    const text = prepared.lines.join("\n");
    void perform(async () => { await copyText(text); if (alive.current) setNotice(() => () => t.recoveryKey.copied); }, () => t.recoveryKey.copyFailed);
  }
  function save() {
    if (!prepared) return;
    const { preparedId } = prepared;
    void perform(async () => {
      const { saved } = await saveRecoveryKey({ preparedId });
      if (saved && alive.current) setNotice(() => () => t.recoveryKey.saved);
    }, () => t.recoveryKey.saveFailed);
  }

  async function close() {
    if (busy) return;
    if (prepared && !await askConfirm({
      title: t.recoveryKey.discard.title, message: purpose === "reissue" ? t.recoveryKey.discard.messageReissue : t.recoveryKey.discard.message,
      confirmLabel: t.recoveryKey.discard.confirm, cancelLabel: t.recoveryKey.discard.keep
    })) return;
    if (alive.current) onClose();
  }

  function moveTo(next: Step) { setFailure(null); setNotice(null); setEntered(""); setStep(next); }

  return <dialog ref={dialog} className="vault-tool-dialog recovery-key-dialog" aria-labelledby="recovery-key-title"
    onCancel={(event) => { event.preventDefault(); void close(); }}>
    <header className="vault-tool-heading"><h2 id="recovery-key-title">{t.recoveryKey.titles[purpose]}</h2>
      <button className="icon-btn" type="button" aria-label={t.common.close} data-tooltip={t.common.close} disabled={busy} onClick={() => void close()}><CloseIcon /></button></header>
    <div className="dialog-body">
      {step === "authorize" && <form id="recovery-key-form" className="dialog-form" onSubmit={authorize}>
        <p className="dialog-lead">{t.recoveryKey.leads[purpose]}</p>
        {disabling && <div className="dialog-notice dialog-notice--danger" role="note"><WarningIcon /><p>{t.recoveryKey.disableRisk}</p></div>}
        {/* The new key is shown with this again, so a reissue keeps its own warning alone here. */}
        {purpose === "enable" && <div className="dialog-notice dialog-notice--warning" role="note"><WarningIcon /><p><strong>{t.recoveryKey.risk}</strong>{t.common.sentenceGap}{t.recoveryKey.riskNote}</p></div>}
        {purpose !== "enable" && <div className={`dialog-notice${purpose === "reissue" ? " dialog-notice--warning" : ""}`} role="note"><WarningIcon /><p><strong>{t.recoveryKey.oldCopies}</strong>{t.common.sentenceGap}{t.recoveryKey.oldCopiesNote}</p></div>}
        <label className="vault-tool-field">{t.recoveryKey.master}
          <PasswordInput data-first label={t.recoveryKey.master} name="recovery-master" autoComplete="current-password" maxLength={1048576} required disabled={busy} value={master} onChange={(event) => setMaster(event.target.value)} /></label>
      </form>}
      {step === "show" && prepared && <div className="dialog-form">
        <p className="dialog-lead">{t.recoveryKey.shown}</p>
        <div className="recovery-key">
          <ol className="recovery-key-lines" aria-label={t.recoveryKey.name} onCopy={(event) => event.preventDefault()}>
            {prepared.lines.map((line, index) => <li key={index} aria-label={t.recoveryKey.line(index + 1, line)}><span className="recovery-key-number" aria-hidden="true">{index + 1}</span><span className="mono">{line}</span></li>)}
          </ol>
          <p className="recovery-key-id">{t.recoveryKey.keyId}<span className="mono">{prepared.keyId}</span></p>
        </div>
        <div className="recovery-key-actions">
          <button className="btn btn--small" type="button" disabled={busy} onClick={copy}><CopyIcon />{t.recoveryKey.copy}</button>
          <button className="btn btn--small" type="button" disabled={busy} onClick={save}><DownloadIcon />{t.recoveryKey.saveText}</button>
          <span className="field-note">{t.recoveryKey.saveNote}</span>
        </div>
        {notice && <p role="status" className="dialog-result dialog-result--done"><CheckIcon /><span>{notice()}</span></p>}
        <div className="dialog-notice dialog-notice--warning" role="note"><WarningIcon /><p><strong>{t.recoveryKey.risk}</strong>{t.common.sentenceGap}{t.recoveryKey.riskNote}</p></div>
        <p className="field-note recovery-key-lock-note">{t.recoveryKey.lockNote}</p>
      </div>}
      {step === "confirm" && <form id="recovery-key-form" className="dialog-form" onSubmit={confirm}>
        <p className="dialog-lead">{t.recoveryKey.enterAgain}</p>
        <RecoveryKeyField label={t.recoveryKey.input} value={entered} invalid={Boolean(failure)} disabled={busy} onChange={setEntered} />
      </form>}
      {(done || failure) && <div className="maintenance-result recovery-key-result">
        {done && <p role="status" className="dialog-result dialog-result--done"><CheckIcon /><span>{done()}</span></p>}
        {failure && <p role="alert" className="dialog-result dialog-result--error"><WarningIcon /><span>{errorText(failure.cause, failure.fallback())}</span></p>}
      </div>}
    </div>
    <footer className="dialog-footer">
      {step === "authorize" && <>
        <button className="btn" type="button" disabled={busy} onClick={() => void close()}>{t.common.cancel}</button>
        <button className={`btn ${disabling ? "btn--danger" : "btn--primary"}`} type="submit" form="recovery-key-form" disabled={busy}>
          {disabling ? (busy ? t.recoveryKey.disabling : t.recoveryKey.actions.disable) : busy ? t.recoveryKey.creating : t.recoveryKey.create}</button>
      </>}
      {step === "show" && <>
        <button className="btn" type="button" disabled={busy} onClick={() => void close()}>{t.common.cancel}</button>
        <button data-first className="btn btn--primary" type="button" disabled={busy} onClick={() => moveTo("confirm")}>{t.recoveryKey.next}</button>
      </>}
      {step === "confirm" && <>
        <button className="btn" type="button" disabled={busy} onClick={() => moveTo("show")}>{t.recoveryKey.showAgain}</button>
        <button className="btn btn--primary" type="submit" form="recovery-key-form" disabled={busy || !entered.trim()}>{busy ? t.recoveryKey.confirming : t.recoveryKey.confirm}</button>
      </>}
      {step === "done" && <button data-first className="btn btn--primary" type="button" onClick={() => void close()}>{t.common.close}</button>}
    </footer>
  </dialog>;
}
