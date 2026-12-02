import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { AppUpdateState } from "@password-manager/shared/types";
import { releaseNotesToText } from "../lib/release-notes";
import { CheckIcon, CloseIcon, DownloadIcon, InfoIcon, WarningIcon } from "./Icons";
import { showModalDialog } from "../lib/modal";
import { askDiscard } from "../lib/confirm";
import { errorText, t } from "../lib/i18n";

type StatusView = { tone: "done" | "new" | "busy" | "error" | "quiet"; title: string; note?: string };

/** What the update state means to the user: one line that says where things stand, and what comes next. */
function statusView(state: AppUpdateState | null, hasApi: boolean, isSaving: boolean): StatusView | null {
  if (!hasApi || state?.status === "unsupported") {
    return { tone: "quiet", title: t.update.unsupported, note: t.update.unsupportedNote };
  }
  if (!state) return null;
  switch (state.status) {
    case "idle": return { tone: "quiet", title: t.update.idle, note: t.update.idleNote };
    case "checking": return { tone: "busy", title: t.update.checking };
    case "current": return { tone: "done", title: t.update.current };
    case "available": return { tone: "new", title: t.update.available(state.latestVersion), note: t.update.availableNote };
    case "downloading": return { tone: "new", title: t.update.downloading(state.latestVersion) };
    case "downloaded": return { tone: "new", title: t.update.downloaded,
      note: isSaving ? t.update.afterSave : t.update.locksFirst };
    case "installing": return { tone: "busy", title: t.update.installing };
    case "error": return { tone: "error", title: t.update.failed, note: state.errorCode && errorText({ code: state.errorCode }, "") };
    default: return null;
  }
}

export function AppInfo({ hasUnsavedChanges, isSaving, renderTrigger, onClose }: {
  hasUnsavedChanges: boolean;
  isSaving: boolean;
  renderTrigger?: (open: () => void) => ReactNode;
  onClose?: () => void;
}) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const api = window.passwordManager;
  const [state, setState] = useState<AppUpdateState | null>(null);
  // Kept as what failed, so the text follows the display language.
  const [error, setError] = useState<"stateFailed" | "actionFailed" | null>(null);
  const releaseNotes = useMemo(() => releaseNotesToText(state?.releaseNotes ?? ""), [state?.releaseNotes]);
  useEffect(() => {
    if (!api) return;
    let active = true;
    let receivedEvent = false;
    const unsubscribe = api.onUpdateState((next) => { receivedEvent = true; setState(next); });
    void api.getUpdateState().then((next) => { if (active && !receivedEvent) setState(next); })
      .catch(() => { if (active) setError("stateFailed"); });
    return () => { active = false; unsubscribe(); };
  }, [api]);

  async function run(action: () => Promise<void>) {
    setError(null);
    try { await action(); }
    catch { setError("actionFailed"); }
  }
  const status = state?.status;
  const close = () => dialogRef.current?.close();
  const open = () => { if (!dialogRef.current?.open) { if (dialogRef.current) showModalDialog(dialogRef.current); } };
  const view = statusView(state, Boolean(api), isSaving);
  // The notes come with a newer version; the state that has them names it.
  const showNotes = Boolean(releaseNotes) && ["available", "downloading", "downloaded"].includes(status ?? "");
  const icon = view?.tone === "busy" ? <span className="spinner" aria-hidden="true" />
    : view?.tone === "done" || status === "downloaded" ? <CheckIcon /> : view?.tone === "new" ? <DownloadIcon /> : view?.tone === "error" ? <WarningIcon /> : <InfoIcon />;
  return <>
    {renderTrigger ? renderTrigger(open) : <button className="btn" onClick={open}>{t.update.title}</button>}
    <dialog className="app-info-dialog" ref={dialogRef} aria-labelledby="app-info-title" onClose={onClose}>
      <header className="vault-tool-heading">
        <h2 id="app-info-title">{t.update.title}</h2>
        <button className="icon-btn" type="button" aria-label={t.common.close} data-tooltip={t.common.close} onClick={close}><CloseIcon /></button>
      </header>
      <div className="dialog-body">
        <div className="about-hero">
          <img className="about-icon" src="./icon.png" alt="" width={56} height={56} />
          <div>
            <p className="about-name">CIPHER VAULT</p>
            {state && <p className="about-version">{t.update.version}<span className="mono">{state.currentVersion}</span></p>}
          </div>
        </div>
        {view && <section className={`update-status update-status--${view.tone}`} role={view.tone === "error" ? "alert" : undefined} aria-live={view.tone === "error" ? undefined : "polite"} aria-label={t.update.status}>
          <span className="update-status-icon">{icon}</span>
          <div>
            <p className="update-status-title">{view.title}</p>
            {view.note && <p className="update-status-note">{view.note}</p>}
            {status === "downloading" && <div className="update-progress">
              <progress aria-label={t.update.progress} max="100" value={state?.progress ?? 0} /><span className="mono">{Math.floor(state?.progress ?? 0)}%</span>
            </div>}
          </div>
        </section>}
        {showNotes && <section className="about-section" aria-labelledby="app-info-notes">
          <h3 className="dialog-section-title" id="app-info-notes">{t.update.notes(state?.latestVersion)}</h3>
          {t.update.notesLanguage && <p className="field-note">{t.update.notesLanguage}</p>}
          <p className="about-notes" lang="ja">{releaseNotes}</p>
        </section>}
        {error && <p className="settings-error about-dialog-error" role="alert">{t.update[error]}</p>}
      </div>
      <footer className="dialog-footer dialog-footer--split">
        <p className="dialog-footer-meta"><span>{t.update.network}</span><span>{t.update.privacy}</span></p>
        <div className="app-info-actions dialog-actions">
          {api && status && ["idle", "current", "error"].includes(status) && <button className="btn" onClick={() => void run(api.checkForUpdates)}>{t.update.check}</button>}
          {api && status === "available" && <button className="btn btn--primary" onClick={() => void run(api.downloadUpdate)}>{t.update.download}</button>}
          {api && status === "downloaded" && <>
            <button className="btn" onClick={close}>{t.update.later}</button>
            <button className="btn btn--primary" disabled={isSaving} onClick={() => void run(async () => {
              if (hasUnsavedChanges && !await askDiscard("update")) return;
              // The question was answered here, so the desktop side is told there is nothing left to keep.
              if (await api.installUpdate(false) === false) close();
            })}>{t.update.install}</button>
          </>}
          {api && status === "unsupported" && <button className="btn" onClick={() => void run(api.openReleasePage)}>{t.update.openPage}</button>}
        </div>
      </footer>
    </dialog>
  </>;
}
