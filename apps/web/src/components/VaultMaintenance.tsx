import { useEffect, useRef, useState, type FormEvent } from "react";
import type { VaultMaintenanceOperation, VaultStatus } from "@password-manager/shared/types";
import { cancelVaultMaintenance, fetchVaultStatus, runVaultMaintenance } from "../lib/api";
import { FieldInput, PasswordInput } from "./FieldInput";
import { CheckIcon, CloseIcon, InfoIcon, WarningIcon } from "./Icons";
import { showModalDialog } from "../lib/modal";
import { errorText, t } from "../lib/i18n";

const empty = () => ({ master: "", next: "", nextConfirm: "", backup: "", backupConfirm: "" });

export function VaultMaintenance({ status, requested, opened, onClose }: { status: VaultStatus; requested?: VaultMaintenanceOperation | null; opened: boolean; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null), form = useRef<HTMLFormElement>(null), firstInput = useRef<HTMLInputElement>(null);
  const busyRef = useRef(false), alive = useRef(true), source = useRef(""), wasOpened = useRef(false);
  const cancelRequested = useRef(false);
  // Read before the change: the vault that takes over has no recovery key.
  const hadRecoveryKey = useRef(false);
  const fallback = (): VaultMaintenanceOperation => "rekey";
  const [operation, setOperation] = useState<VaultMaintenanceOperation>(status.maintenance?.state === "recovery-required" ? "recover" : fallback());
  const [fields, setFields] = useState(empty), [acknowledged, setAcknowledged] = useState(false);
  const [busy, setBusy] = useState(false), [cancelBusy, setCancelBusy] = useState(false), [error, setError] = useState(""), [message, setMessage] = useState("");
  const required = status.maintenance?.state !== undefined && status.maintenance.state !== "ready";
  const processing = busy || status.maintenance?.state === "running";
  const reset = operation === "reset" || (operation === "recover" && status.maintenance?.recoveryOperation === "reset");
  const unavailable = operation === "recover" && status.maintenance?.state === "recovery-required" && !status.maintenance.recoveryOperation;
  const lockedResult = !required && !status.isUnlocked && !processing;
  const showForm = !unavailable && !processing && !lockedResult;

  function clearSecrets() {
    form.current?.querySelectorAll<HTMLInputElement>('.password-input-wrap > input').forEach(input => { input.value = ""; });
    setFields(empty()); setAcknowledged(false);
  }
  useEffect(() => { alive.current = true; return () => { alive.current = false; if (busyRef.current) void cancelVaultMaintenance(source.current).catch(() => undefined); }; }, []);
  useEffect(() => {
    if (opened) {
      if (!wasOpened.current) {
        cancelRequested.current = false;
        clearSecrets(); setError(""); setMessage("");
        setOperation(status.maintenance?.state === "recovery-required" ? "recover" : status.maintenance?.operation ?? requested ?? fallback());
      }
      if (dialog.current && !dialog.current.open) showModalDialog(dialog.current);
      if (!processing) firstInput.current?.focus();
    } else { dialog.current?.close(); clearSecrets(); }
    wasOpened.current = opened;
  }, [opened]);
  useEffect(() => {
    if (busyRef.current) return;
    clearSecrets();
    if (status.maintenance?.state === "recovery-required") setOperation("recover");
    else if (status.maintenance?.state === "running" && status.maintenance.operation) { setMessage(""); setError(""); setOperation(status.maintenance.operation); }
  }, [status.sessionId, status.isUnlocked, status.maintenance?.state, busy]);

  async function submit(event: FormEvent) {
    event.preventDefault(); if (processing || unavailable) return;
    if (fields.next !== fields.nextConfirm || (operation !== "recover" && fields.backup !== fields.backupConfirm)) { setError(t.common.mismatch); return; }
    if (fields.master === fields.next) { setError(t.maintenance.sameMaster); return; }
    if (reset && !acknowledged) { setError(t.maintenance.confirmReset); return; }
    const payload = { operation, masterPassword: fields.master, newMasterPassword: fields.next, confirmNewMasterPassword: fields.nextConfirm,
      backupPassphrase: fields.backup, ...(operation !== "recover" ? { confirmBackupPassphrase: fields.backupConfirm } : {}), ...(reset ? { confirmation: "RESET_ALL_DATA" as const } : {}) };
    hadRecoveryKey.current = status.recoveryKey?.enabled === true;
    source.current = status.sessionId; cancelRequested.current = false; busyRef.current = true; setBusy(true); setError(""); setMessage(""); clearSecrets();
    try {
      const result = await runVaultMaintenance(payload);
      if (alive.current) setMessage(result.maintenance?.state !== "ready" ? t.maintenance.checkState
        : hadRecoveryKey.current && !result.recoveryKey?.enabled ? `${t.maintenance.changed}${t.common.sentenceGap}${t.maintenance.recoveryKeyGone}` : t.maintenance.changed);
    } catch (cause) { if (alive.current) {
      if (cancelRequested.current) setMessage(t.maintenance.cancelled);
      else setError(errorText(cause, t.maintenance.failed));
    } }
    finally { busyRef.current = false; if (alive.current) { setBusy(false); clearSecrets(); } }
  }
  async function cancel() {
    if (cancelBusy) return; cancelRequested.current = true; setCancelBusy(true); setError("");
    try {
      const result = await cancelVaultMaintenance(busyRef.current ? source.current : status.maintenance?.sourceSessionId || status.sessionId);
      if (alive.current) setMessage(result.requested ? t.maintenance.cancelRequested : t.maintenance.cancelTooLate);
    } catch (cause) { cancelRequested.current = false; if (alive.current) setError(errorText(cause, t.maintenance.cancelUnknown)); }
    finally { if (alive.current) setCancelBusy(false); }
  }
  function close() { if (required || processing) return; clearSecrets(); dialog.current?.close(); onClose(); }

  const recover = operation === "recover";
  return <dialog ref={dialog} className="vault-tool-dialog vault-maintenance-dialog" aria-labelledby="maintenance-title"
    onCancel={event => { event.preventDefault(); if (!required && !processing) close(); }}
    onClose={() => { if (dialog.current?.open) return; clearSecrets(); document.querySelector<HTMLInputElement>(".cipher-form input")?.focus(); }}>
    <header className="vault-tool-heading"><h2 id="maintenance-title">{t.maintenance.titles[operation]}</h2>
      {!required && !processing && <button className="icon-btn" type="button" aria-label={t.common.close} data-tooltip={t.common.close} onClick={close}><CloseIcon /></button>}</header>
    <div className="dialog-body">
      {unavailable ? <div role="alert" className="dialog-notice dialog-notice--danger"><WarningIcon />
        <p>{t.maintenance.unavailable}</p></div>
        : processing ? <p role="status" className="dialog-busy"><span className="spinner" aria-hidden="true" />{t.maintenance.running}</p>
        : lockedResult ? (message ? null : <p className="dialog-lead">{t.maintenance.reopen}</p>)
        : <form id="maintenance-form" className="dialog-form" ref={form} onSubmit={event => void submit(event)}>
          {/* Emptying the vault is said as a warning; the other operations only explain what is kept. */}
          {reset ? <div className="dialog-notice dialog-notice--danger" role="note"><WarningIcon /><p>{t.maintenance.leads[operation]}</p></div>
            : <p className="dialog-lead">{t.maintenance.leads[operation]}</p>}
          {!recover && status.recoveryKey?.enabled && <div className="dialog-notice dialog-notice--warning" role="note"><WarningIcon />
            <p><strong>{t.maintenance.recoveryKeyStops}</strong>{t.common.sentenceGap}{t.maintenance.recoveryKeyStopsNote}</p></div>}
          {!recover && status.windowsHello?.state === "on" && <div className="dialog-notice" role="note"><InfoIcon />
            <p>{t.maintenance.helloStops}</p></div>}
          {/* The labels stay siblings, in this order; space and a line, not headings, set the current password, the new one and the recovery one apart. */}
          <div className="maintenance-fields">
            <label className="vault-tool-field">{recover ? t.maintenance.masterBefore : t.maintenance.masterCurrent}
              <PasswordInput ref={firstInput} label={recover ? t.maintenance.masterBefore : t.maintenance.masterCurrent} autoComplete="current-password" maxLength={1048576} required value={fields.master} onChange={e => setFields({ ...fields, master: e.target.value })} /></label>
            <label className="vault-tool-field maintenance-group-start">{recover ? t.maintenance.masterChosen : t.maintenance.masterNew}
              <PasswordInput label={recover ? t.maintenance.masterChosen : t.maintenance.masterNew} autoComplete="new-password" minLength={12} maxLength={1048576} required placeholder={t.common.twelveOrMore} value={fields.next} onChange={e => setFields({ ...fields, next: e.target.value })} /></label>
            <label className="vault-tool-field">{t.common.again}
              <PasswordInput label={t.common.again} autoComplete="new-password" minLength={12} maxLength={1048576} required value={fields.nextConfirm} onChange={e => setFields({ ...fields, nextConfirm: e.target.value })} /></label>
            <label className="vault-tool-field maintenance-group-start">{t.maintenance.recovery}
              <PasswordInput label={t.maintenance.recovery} autoComplete={recover ? "off" : "new-password"} minLength={12} maxLength={1024} required placeholder={recover ? undefined : t.common.twelveOrMore}
                aria-describedby={recover ? undefined : "maintenance-backup-note"} value={fields.backup} onChange={e => setFields({ ...fields, backup: e.target.value })} /></label>
            {!recover && <p className="field-note" id="maintenance-backup-note">{reset ? t.maintenance.recoveryNoteReset : t.maintenance.recoveryNote}</p>}
            {!recover && <label className="vault-tool-field">{t.common.again}
              <PasswordInput label={t.common.again} autoComplete="new-password" minLength={12} maxLength={1024} required value={fields.backupConfirm} onChange={e => setFields({ ...fields, backupConfirm: e.target.value })} /></label>}
          </div>
          {reset && <label className="maintenance-acknowledgement"><FieldInput type="checkbox" required checked={acknowledged} onChange={e => setAcknowledged(e.target.checked)} />{t.maintenance.acknowledge}</label>}
        </form>}
      {(message || error) && <div className="maintenance-result">
        {message && <p role="status" className="dialog-result dialog-result--done"><CheckIcon /><span>{message}</span></p>}
        {error && <p role="alert" className="dialog-result dialog-result--error"><WarningIcon /><span>{error}</span></p>}
      </div>}
    </div>
    {processing ? <footer className="dialog-footer maintenance-actions"><button className="btn" type="button" disabled={cancelBusy} onClick={() => void cancel()}>{t.maintenance.stop}</button></footer>
      : showForm ? <footer className="dialog-footer maintenance-actions">
        {required && <button className="btn" type="button" onClick={() => void fetchVaultStatus().catch(() => setError(t.maintenance.stateFailed))}>{t.maintenance.readState}</button>}
        {!required && <button className="btn" type="button" onClick={close}>{t.common.cancel}</button>}
        <button className={`btn ${reset ? "btn--danger" : "btn--primary"}`} type="submit" form="maintenance-form">{t.maintenance.submit[operation]}</button>
      </footer>
      : required ? <footer className="dialog-footer maintenance-actions">
        <button className="btn" type="button" onClick={() => void fetchVaultStatus().catch(() => setError(t.maintenance.stateFailed))}>{t.maintenance.readState}</button>
      </footer>
      : lockedResult ? <footer className="dialog-footer maintenance-actions"><button className="btn btn--primary" type="button" onClick={close}>{t.common.close}</button></footer> : null}
  </dialog>;
}
