import { useEffect, useRef, useState, type ReactNode } from "react";
import type { AuditIssue, SecurityAudit } from "@password-manager/shared/types";
import { auditVault, exportBackup, restoreBackup } from "../lib/api";
import { CheckIcon, CloseIcon, FileIcon, InfoIcon, WarningIcon } from "./Icons";
import { showModalDialog } from "../lib/modal";

const labels: Record<AuditIssue, string> = {
  weak: "推測されやすい", duplicate: "使い回し", oldPassword: "1年以上変更なし",
  missingUrl: "URLなし", staleEntry: "1年以上更新なし"
};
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
  const [passphrase, setPassphrase] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [restorePassphrase, setRestorePassphrase] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  function clearSecrets() {
    setPassphrase(""); setConfirmation(""); setRestorePassphrase(""); setFile(null);
    if (fileInput.current) fileInput.current.value = "";
  }

  async function run(action: () => Promise<void>) {
    if (busy) return;
    setBusy(true); setError(""); setMessage("");
    try { await action(); }
    catch (cause) { if (alive.current) setError(cause instanceof Error ? cause.message : "うまくいきませんでした"); }
    finally { if (alive.current) { setBusy(false); setPassphrase(""); setConfirmation(""); setRestorePassphrase(""); } }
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
    if (passphrase !== confirmation) { setError("もう一度入力した内容が一致しません"); return; }
    await run(async () => {
      const result = await exportBackup({ passphrase });
      if (!alive.current) return;
      const url = URL.createObjectURL(new Blob([result.content], { type: "application/octet-stream" }));
      const anchor = document.createElement("a");
      anchor.href = url; anchor.download = result.fileName;
      document.body.append(anchor); anchor.click(); anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 30000);
      setMessage("ファイルの保存を始めました。保存先に .cvault ファイルがあるか確かめてください。");
    });
  }

  async function restore() {
    await run(async () => {
      if (!file) throw new Error(".cvault ファイルを選んでください");
      if (file.size > MAX_BACKUP_BYTES) throw new Error("16 MiBまでのファイルを選んでください");
      const content = await file.text();
      if (!alive.current) return;
      const result = await restoreBackup({ passphrase: restorePassphrase, content });
      if (!alive.current) return;
      clearSecrets();
      await onRefresh();
      if (alive.current) setMessage(`${result.restoredCount}件を読み込みました。`);
    });
  }

  const urgentItems = audit?.items.filter(isUrgent) ?? [];
  const reviewItems = audit?.items.filter((item) => !isUrgent(item)) ?? [];
  const visible = (items: AuditItem[]) => items.filter((item) => !filter || item.issues.includes(filter));
  const filterChip = (issue: AuditIssue) => {
    const count = audit?.counts[issue] ?? 0;
    return <button key={issue} type="button" className="audit-chip" aria-pressed={filter === issue} disabled={count === 0 && filter !== issue}
      onClick={() => setFilter(filter === issue ? null : issue)}>
      <span>{labels[issue]}</span><span className={`audit-count ${count && URGENT.includes(issue) ? "audit-count--urgent" : ""}`}>{count}</span>
    </button>;
  };
  const auditRow = (item: AuditItem) => <div className="audit-row" key={item.id}>
    <div className="audit-row-text">
      <p className="audit-row-name" title={item.serviceName}>{item.serviceName}</p>
      <p className="audit-reasons">{[...URGENT, ...REVIEW].filter((issue) => item.issues.includes(issue)).map((issue) =>
        <span key={issue} className={`audit-reason ${URGENT.includes(issue) ? "audit-reason--urgent" : ""}`}>{URGENT.includes(issue) && <WarningIcon />}{labels[issue]}</span>)}</p>
    </div>
    <button className="btn btn--small" type="button" aria-label={`${item.serviceName}を開く`} onClick={() => { dialog.current?.close(); void onSelect(item.id); }}>開く</button>
  </div>;
  const auditGroup = (title: string, items: AuditItem[]) => items.length > 0 && <section className="audit-group" aria-label={title}>
    <h3 className="dialog-section-title">{title}<span className="audit-count"> {items.length}</span></h3>
    {items.map(auditRow)}
  </section>;
  const shownUrgent = visible(urgentItems), shownReview = visible(reviewItems);
  const checkedAt = audit ? new Date(audit.checkedAt).toLocaleString("ja-JP", { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "";

  return <>
    {renderTrigger ? renderTrigger(open) : <>
      <button className="btn" disabled={disabled} onClick={() => open("audit")}>パスワードの点検</button>
      <button className="btn" disabled={disabled} onClick={() => open("backup")}>バックアップ</button>
    </>}
    <dialog ref={dialog} className={`vault-tool-dialog ${panel === "audit" ? "audit-dialog" : "backup-dialog"}`} aria-labelledby="vault-tool-title"
      onCancel={(event) => { if (busy) event.preventDefault(); }}
      onClose={() => { clearSecrets(); setAudit(null); onClose?.(); }}>
      <header className="vault-tool-heading">
        <h2 id="vault-tool-title">{panel === "audit" ? "パスワードの点検" : "バックアップ"}</h2>
        <button className="icon-btn" type="button" aria-label="閉じる" data-tooltip="閉じる" disabled={busy} onClick={() => dialog.current?.close()}><CloseIcon /></button>
      </header>
      {panel === "audit" ? <>
        <div className="dialog-body" ref={body}>
          {!audit ? <p className="dialog-busy" role="status">{busy && <><span className="spinner" aria-hidden="true" />点検しています…</>}</p>
            : audit.total === 0 ? <p className="dialog-lead">項目を保存すると点検できます。</p>
            : <>
              <div className={`audit-summary ${urgentItems.length ? "audit-summary--attention" : ""}`}>
                <div className="audit-gauge">
                  <svg viewBox="0 0 40 40" aria-hidden="true">
                    <circle className="audit-gauge-track" cx="20" cy="20" r="17" strokeWidth="3" />
                    <circle className="audit-gauge-value" cx="20" cy="20" r="17" strokeWidth="3" pathLength="100" strokeDashoffset={100 - (audit.score ?? 0)} />
                  </svg>
                  <p className="audit-score"><span className="sr-only">スコア</span><strong>{audit.score ?? "—"}</strong><small>/ 100</small></p>
                </div>
                <div>
                  <p className="audit-verdict">{urgentItems.length ? `${urgentItems.length}件に直したい点があります` : "直したい点はありません"}</p>
                  <p className="audit-verdict-note">
                    {audit.total}件を点検しました。{reviewItems.length ? `${urgentItems.length ? "ほかに" : ""}${reviewItems.length}件に、余裕があれば見直したい点があります。` : ""}
                  </p>
                </div>
              </div>
              {audit.items.length > 0 ? <>
                <div className="audit-filters" role="group" aria-label="点検結果の絞り込み">
                  <div className="audit-filter-group"><span className="audit-filter-label">直したほうがいい</span><div className="audit-chips">{URGENT.map(filterChip)}</div></div>
                  <div className="audit-filter-group"><span className="audit-filter-label">余裕があれば見直す</span><div className="audit-chips">{REVIEW.map(filterChip)}</div></div>
                </div>
                {auditGroup("直したほうがいい", shownUrgent)}
                {auditGroup("余裕があれば見直す", shownReview)}
                {shownUrgent.length + shownReview.length === 0 && <p className="dialog-lead">当てはまる項目はありません</p>}
              </> : <p className="audit-empty"><CheckIcon />見直す項目はありません</p>}
              <details className="vault-tool-details"><summary>スコアの決め方</summary>
                <p>推測されやすいパスワードや使い回しが多いほど、点数が下がります。</p>
                <p>1年以上変更していないパスワード、URLのない項目、1年以上更新していない項目は、点数に影響しません。</p>
                {audit.unknownPasswordAgeCount > 0 && <p>パスワードを変えた日がわからない項目が{audit.unknownPasswordAgeCount}件あります。次に変えた日から記録します。</p>}
                <p>流出したパスワードかどうかは確認していません。100点でも安全とは限りません。</p>
              </details>
            </>}
          {error && <p role="alert" className="settings-error">{error}</p>}
        </div>
        <footer className="dialog-footer dialog-footer--split">
          <span className="dialog-footer-meta">{audit ? `${checkedAt} に点検` : ""}</span>
          <button className="btn" type="button" disabled={busy} onClick={() => void scan()}>もう一度点検</button>
        </footer>
      </> : <>
        <div className="dialog-body" ref={body}>
          <div className="segmented backup-tabs" role="tablist" aria-label="バックアップの操作">
            <button type="button" role="tab" aria-selected={backupTab === "export"} disabled={busy} onClick={() => switchBackupTab("export")}>書き出す</button>
            <button type="button" role="tab" aria-selected={backupTab === "restore"} disabled={busy} onClick={() => switchBackupTab("restore")}>読み込む</button>
          </div>
          <div className="backup-panel">
            {backupTab === "export" ? <>
              <p className="dialog-lead">すべての項目を、パスワードで暗号化した1つの .cvault ファイルに保存します。</p>
              <form id="backup-export" className="dialog-form" onSubmit={(event) => { event.preventDefault(); void saveBackup(); }}>
                <label className="vault-tool-field">バックアップ用パスワード
                  <input type="password" autoComplete="new-password" minLength={12} maxLength={1024} required disabled={busy} placeholder="12文字以上"
                    aria-describedby="backup-passphrase-note" value={passphrase} onChange={(event) => setPassphrase(event.target.value)} /></label>
                <p className="field-note" id="backup-passphrase-note">読み込むときに必要です。ファイルとは別の場所に控えてください。</p>
                <label className="vault-tool-field">もう一度入力
                  <input type="password" autoComplete="new-password" maxLength={1024} required disabled={busy}
                    value={confirmation} onChange={(event) => setConfirmation(event.target.value)} /></label>
              </form>
            </> : entryCount > 0 ? <div className="dialog-notice" role="note">
              <InfoIcon />
              <p><strong>読み込めるのは、項目が1件もない保管庫だけです。</strong>今の保管庫には{entryCount}件の項目があるため、読み込めません。</p>
            </div> : <>
              <p className="dialog-lead">書き出した .cvault ファイルから、すべての項目を読み込みます。</p>
              <form id="backup-restore" className="dialog-form" onSubmit={(event) => { event.preventDefault(); void restore(); }}>
                <label className={`file-drop ${file ? "file-drop--chosen" : ""}`}>
                  <FileIcon />{file ? file.name : ".cvault ファイルを選ぶ"}
                  <input ref={fileInput} type="file" accept=".cvault" disabled={busy} onChange={(event) => setFile(event.target.files?.[0] ?? null)} />
                </label>
                <label className="vault-tool-field">バックアップ用パスワード
                  <input type="password" autoComplete="off" maxLength={1024} required disabled={busy}
                    value={restorePassphrase} onChange={(event) => setRestorePassphrase(event.target.value)} /></label>
              </form>
            </>}
            {busy && <p className="dialog-busy" role="status"><span className="spinner" aria-hidden="true" />処理しています…</p>}
            {message && <p role="status" className="dialog-result dialog-result--done"><CheckIcon /><span>{message}</span></p>}
            {error && <p role="alert" className="dialog-result dialog-result--error"><WarningIcon /><span>{error}</span></p>}
          </div>
        </div>
        <footer className="dialog-footer">
          {backupTab === "export"
            ? <button className="btn btn--primary" type="submit" form="backup-export" disabled={busy}>{entryCount}件を書き出す</button>
            : <button className="btn btn--primary" type="submit" form="backup-restore" disabled={busy || entryCount > 0 || !file || restorePassphrase.length < 12}>読み込む</button>}
        </footer>
      </>}
    </dialog>
  </>;
}
