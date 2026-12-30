import { useEffect, useRef, useState, type ReactNode } from "react";
import type { AuditIssue, SecurityAudit } from "@password-manager/shared/types";
import { auditVault, exportBackup, restoreBackup } from "../lib/api";
import { PasswordInput } from "./FieldInput";
import { CheckIcon, CloseIcon, FileIcon, InfoIcon, WarningIcon } from "./Icons";
import { showModalDialog } from "../lib/modal";
import { AppError, errorText, formatDayTime, t } from "../lib/i18n";

// The score counts only these; the others are worth a look but do not make a password unsafe.
const URGENT: AuditIssue[] = ["weak", "duplicate"];
const REVIEW: AuditIssue[] = ["oldPassword", "missingUrl", "staleEntry"];
const MAX_BACKUP_BYTES = 16 * 1024 * 1024;
type AuditItem = SecurityAudit["items"][number];
const isUrgent = (item: AuditItem) => item.issues.some((issue) => URGENT.includes(issue));

export function VaultTools({ entryCount, disabled, onRefresh, onSelect, renderTrigger, onClose }: {
  entryCount: number; disabled: boolean; onRefresh: () => Promise<void>; onSelect: (id: string) => Promise<void>;
  renderTrigger?: (open: (panel: "audit" | "backup") => void) => ReactNode;
  onClose?: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const body = useRef<HTMLDivElement>(null);
  const alive = useRef(false);
  const [panel, setPanel] = useState<"audit" | "backup">("audit");
  const [backupTab, setBackupTab] = useState<"export" | "restore">("export");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [audit, setAudit] = useState<SecurityAudit | null>(null);
  const [filter, setFilter] = useState<AuditIssue | null>(null);
  const [master, setMaster] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [restorePassphrase, setRestorePassphrase] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  function clearSecrets() {
    setMaster(""); setPassphrase(""); setConfirmation(""); setRestorePassphrase(""); setFile(null);
    if (fileInput.current) fileInput.current.value = "";
  }

  async function run(action: () => Promise<void>) {
    if (busy) return;
    setBusy(true); setError(""); setMessage("");
    let keep = false;
    try { await action(); }
    catch (cause) {
      if (alive.current) setError(errorText(cause, t.backup.failed));
      // Only the master password was wrong, so the new password need not be typed again.
      keep = (cause as { code?: unknown } | null)?.code === "wrongMasterPassword";
    } finally {
      if (alive.current) { setBusy(false); setMaster(""); setRestorePassphrase(""); if (!keep) { setPassphrase(""); setConfirmation(""); } }
    }
  }

  async function scan() {
    setAudit(null);
    await run(async () => {
      const result = await auditVault();
      if (alive.current) setAudit(result);
    });
  }

  function open(next: "audit" | "backup") {
    if (disabled || busy) return;
    setPanel(next); setBackupTab("export"); setError(""); setMessage(""); setFilter(null); setAudit(null); clearSecrets();
    if (dialog.current) showModalDialog(dialog.current);
    // The element stays mounted with the last scroll; each opening starts from the top.
    body.current?.scrollTo(0, 0);
    if (next === "audit") void scan();
  }

  function switchBackupTab(next: "export" | "restore") {
    if (busy) return;
    setBackupTab(next); setError(""); setMessage(""); clearSecrets();
  }

  async function saveBackup() {
    if (passphrase !== confirmation) { setError(t.common.mismatch); return; }
    await run(async () => {
      const result = await exportBackup({ masterPassword: master, passphrase });
      if (!alive.current) return;
      const url = URL.createObjectURL(new Blob([result.content], { type: "application/octet-stream" }));
      const anchor = document.createElement("a");
      anchor.href = url; anchor.download = result.fileName;
      document.body.append(anchor); anchor.click(); anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 30000);
      setMessage(t.backup.saved);
    });
  }

  async function restore() {
    await run(async () => {
      if (!file) throw new AppError("backupFileRequired");
      if (file.size > MAX_BACKUP_BYTES) throw new AppError("backupFileTooLarge");
      const content = await file.text();
      if (!alive.current) return;
      const result = await restoreBackup({ passphrase: restorePassphrase, content });
      if (!alive.current) return;
      clearSecrets();
      await onRefresh();
      if (alive.current) setMessage(t.backup.restored(result.restoredCount));
    });
  }

  const urgentItems = audit?.items.filter(isUrgent) ?? [];
  const reviewItems = audit?.items.filter((item) => !isUrgent(item)) ?? [];
  const visible = (items: AuditItem[]) => items.filter((item) => !filter || item.issues.includes(filter));
  const filterChip = (issue: AuditIssue) => {
    const count = audit?.counts[issue] ?? 0;
    return <button key={issue} type="button" className="audit-chip" aria-pressed={filter === issue} disabled={count === 0 && filter !== issue}
      onClick={() => setFilter(filter === issue ? null : issue)}>
      <span>{t.audit.issues[issue]}</span><span className={`audit-count ${count && URGENT.includes(issue) ? "audit-count--urgent" : ""}`}>{count}</span>
    </button>;
  };
  const auditRow = (item: AuditItem) => <div className="audit-row" key={item.id}>
    <div className="audit-row-text">
      <p className="audit-row-name" title={item.serviceName}>{item.serviceName}</p>
      <p className="audit-reasons">{[...URGENT, ...REVIEW].filter((issue) => item.issues.includes(issue)).map((issue) =>
        <span key={issue} className={`audit-reason ${URGENT.includes(issue) ? "audit-reason--urgent" : ""}`}>{URGENT.includes(issue) && <WarningIcon />}{t.audit.issues[issue]}</span>)}</p>
    </div>
    <button className="btn btn--small" type="button" aria-label={t.audit.openItem(item.serviceName)} onClick={() => { dialog.current?.close(); void onSelect(item.id); }}>{t.audit.open}</button>
  </div>;
  const auditGroup = (title: string, items: AuditItem[]) => items.length > 0 && <section className="audit-group" aria-label={title}>
    <h3 className="dialog-section-title">{title}<span className="audit-count"> {items.length}</span></h3>
    {items.map(auditRow)}
  </section>;
  const shownUrgent = visible(urgentItems), shownReview = visible(reviewItems);
  const checkedAt = audit ? formatDayTime(audit.checkedAt) : "";

  return <>
    {renderTrigger ? renderTrigger(open) : <>
      <button className="btn" disabled={disabled} onClick={() => open("audit")}>{t.menu.audit}</button>
      <button className="btn" disabled={disabled} onClick={() => open("backup")}>{t.menu.backup}</button>
    </>}
    <dialog ref={dialog} className={`vault-tool-dialog ${panel === "audit" ? "audit-dialog" : "backup-dialog"}`} aria-labelledby="vault-tool-title"
      onCancel={(event) => { if (busy) event.preventDefault(); }}
      onClose={() => { clearSecrets(); setAudit(null); onClose?.(); }}>
      <header className="vault-tool-heading">
        <h2 id="vault-tool-title">{panel === "audit" ? t.menu.audit : t.menu.backup}</h2>
        <button className="icon-btn" type="button" aria-label={t.common.close} data-tooltip={t.common.close} disabled={busy} onClick={() => dialog.current?.close()}><CloseIcon /></button>
      </header>
      {panel === "audit" ? <>
        <div className="dialog-body" ref={body}>
          {!audit ? <p className="dialog-busy" role="status">{busy && <><span className="spinner" aria-hidden="true" />{t.audit.running}</>}</p>
            : audit.total === 0 ? <p className="dialog-lead">{t.audit.nothing}</p>
            : <>
              <div className={`audit-summary ${urgentItems.length ? "audit-summary--attention" : ""}`}>
                <div className="audit-gauge">
                  <svg viewBox="0 0 40 40" aria-hidden="true">
                    <circle className="audit-gauge-track" cx="20" cy="20" r="17" strokeWidth="3" />
                    <circle className="audit-gauge-value" cx="20" cy="20" r="17" strokeWidth="3" pathLength="100" strokeDashoffset={100 - (audit.score ?? 0)} />
                  </svg>
                  <p className="audit-score"><span className="sr-only">{t.audit.score}</span><strong>{audit.score ?? "—"}</strong><small>/ 100</small></p>
                </div>
                <div>
                  <p className="audit-verdict">{urgentItems.length ? t.audit.verdictBad(urgentItems.length) : t.audit.verdictGood}</p>
                  <p className="audit-verdict-note">
                    {t.audit.checked(audit.total, urgentItems.length, reviewItems.length)}
                  </p>
                </div>
              </div>
              {audit.items.length > 0 ? <>
                <div className="audit-filters" role="group" aria-label={t.audit.filters}>
                  <div className="audit-filter-group"><span className="audit-filter-label">{t.audit.urgent}</span><div className="audit-chips">{URGENT.map(filterChip)}</div></div>
                  <div className="audit-filter-group"><span className="audit-filter-label">{t.audit.review}</span><div className="audit-chips">{REVIEW.map(filterChip)}</div></div>
                </div>
                {auditGroup(t.audit.urgent, shownUrgent)}
                {auditGroup(t.audit.review, shownReview)}
                {shownUrgent.length + shownReview.length === 0 && <p className="dialog-lead">{t.audit.noneMatch}</p>}
              </> : <p className="audit-empty"><CheckIcon />{t.audit.allGood}</p>}
              <details className="vault-tool-details"><summary>{t.audit.how}</summary>
                <p>{t.audit.how1}</p>
                <p>{t.audit.how2}</p>
                {audit.unknownPasswordAgeCount > 0 && <p>{t.audit.unknownAge(audit.unknownPasswordAgeCount)}</p>}
                <p>{t.audit.how3}</p>
              </details>
            </>}
          {error && <p role="alert" className="settings-error">{error}</p>}
        </div>
        <footer className="dialog-footer dialog-footer--split">
          <span className="dialog-footer-meta">{audit ? t.audit.checkedAt(checkedAt) : ""}</span>
          <button className="btn" type="button" disabled={busy} onClick={() => void scan()}>{t.audit.again}</button>
        </footer>
      </> : <>
        <div className="dialog-body" ref={body}>
          <div className="segmented backup-tabs" role="tablist" aria-label={t.backup.tabs}>
            <button type="button" role="tab" aria-selected={backupTab === "export"} disabled={busy} onClick={() => switchBackupTab("export")}>{t.backup.export}</button>
            <button type="button" role="tab" aria-selected={backupTab === "restore"} disabled={busy} onClick={() => switchBackupTab("restore")}>{t.backup.restore}</button>
          </div>
          <div className="backup-panel">
            {backupTab === "export" ? <>
              <p className="dialog-lead">{t.backup.exportLead}</p>
              <form key="export" id="backup-export" className="dialog-form" onSubmit={(event) => { event.preventDefault(); void saveBackup(); }}>
                <label className="vault-tool-field">{t.backup.passphrase}
                  <PasswordInput label={t.backup.passphrase} autoComplete="new-password" minLength={12} maxLength={1024} required disabled={busy} placeholder={t.common.twelveOrMore}
                    aria-describedby="backup-passphrase-note" value={passphrase} onChange={(event) => setPassphrase(event.target.value)} /></label>
                <p className="field-note" id="backup-passphrase-note">{t.backup.passphraseNote}</p>
                <label className="vault-tool-field">{t.common.again}
                  <PasswordInput label={t.common.again} autoComplete="new-password" maxLength={1024} required disabled={busy}
                    value={confirmation} onChange={(event) => setConfirmation(event.target.value)} /></label>
                <label className="vault-tool-field backup-master">{t.backup.master}
                  <PasswordInput label={t.backup.master} name="backup-master" autoComplete="current-password" maxLength={1048576} required disabled={busy}
                    value={master} onChange={(event) => setMaster(event.target.value)} /></label>
              </form>
            </> : entryCount > 0 ? <div className="dialog-notice" role="note">
              <InfoIcon />
              <p><strong>{t.backup.onlyEmpty}</strong>{t.common.sentenceGap}{t.backup.onlyEmptyNote(entryCount)}</p>
            </div> : <>
              <p className="dialog-lead">{t.backup.restoreLead}</p>
              <form key="restore" id="backup-restore" className="dialog-form" onSubmit={(event) => { event.preventDefault(); void restore(); }}>
                <label className={`file-drop ${file ? "file-drop--chosen" : ""}`}>
                  <FileIcon />{file ? file.name : t.backup.choose}
                  <input ref={fileInput} type="file" accept=".cvault" disabled={busy} onChange={(event) => setFile(event.target.files?.[0] ?? null)} />
                </label>
                <label className="vault-tool-field">{t.backup.passphrase}
                  <PasswordInput label={t.backup.passphrase} autoComplete="off" maxLength={1024} required disabled={busy}
                    value={restorePassphrase} onChange={(event) => setRestorePassphrase(event.target.value)} /></label>
              </form>
            </>}
            {busy && <p className="dialog-busy" role="status"><span className="spinner" aria-hidden="true" />{t.backup.busy}</p>}
            {message && <p role="status" className="dialog-result dialog-result--done"><CheckIcon /><span>{message}</span></p>}
            {error && <p role="alert" className="dialog-result dialog-result--error"><WarningIcon /><span>{error}</span></p>}
          </div>
        </div>
        <footer className="dialog-footer">
          {backupTab === "export"
            ? <button className="btn btn--primary" type="submit" form="backup-export" disabled={busy}>{t.backup.exportCount(entryCount)}</button>
            : <button className="btn btn--primary" type="submit" form="backup-restore" disabled={busy || entryCount > 0 || !file || restorePassphrase.length < 12}>{t.backup.restore}</button>}
        </footer>
      </>}
    </dialog>
  </>;
}
