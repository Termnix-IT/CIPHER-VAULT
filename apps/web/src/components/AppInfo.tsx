import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { AppUpdateState } from "@password-manager/shared/types";
import { releaseNotesBlocks, releaseNotesToText } from "../lib/release-notes";
import { ArrowRightIcon, CheckIcon, CloseIcon, DownloadIcon, ExternalLinkIcon, InfoIcon, LockIcon, WarningIcon } from "./Icons";
import { showModalDialog } from "../lib/modal";
import { askDiscard } from "../lib/confirm";
import { errorText, t } from "../lib/i18n";

type StatusView = { tone: "done" | "new" | "busy" | "error" | "quiet"; title: string; note?: string };

const STEPS = ["check", "download", "restart"] as const;
/** The step each state waits at or works on. The other states are not on the way to a new version, so they show no steps. */
const STEP_AT: Partial<Record<AppUpdateState["status"], number>> = { available: 1, downloading: 1, downloaded: 2, installing: 2 };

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
    case "available": return { tone: "new", title: t.update.available(state.latestVersion) };
    case "downloading": return { tone: "new", title: t.update.downloading(state.latestVersion), note: t.update.downloadingNote };
    case "downloaded": return { tone: "new", title: t.update.downloaded, note: isSaving ? t.update.afterSave : undefined };
    case "installing": return { tone: "busy", title: t.update.installing, note: t.update.installingNote };
    // A check forgets the version found before it, so an error without one comes from the check itself.
    case "error": return { tone: "error", title: state.latestVersion ? t.update.failed : t.update.checkFailed, note: state.errorCode && errorText({ code: state.errorCode }, "") };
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
  const statusRef = useRef<HTMLDivElement>(null);
  const api = window.passwordManager;
  const [state, setState] = useState<AppUpdateState | null>(null);
  // Kept as what failed, so the text follows the display language.
  const [error, setError] = useState<"stateFailed" | "actionFailed" | null>(null);
  const notes = useMemo(() => releaseNotesBlocks(releaseNotesToText(state?.releaseNotes ?? "")), [state?.releaseNotes]);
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
  // A step's button goes away with its state. The focus moves to what now stands there, instead of being lost.
  useEffect(() => {
    if (dialogRef.current?.open && (!document.activeElement || document.activeElement === document.body)) statusRef.current?.focus();
  }, [status]);
  const close = () => dialogRef.current?.close();
  const open = () => { if (!dialogRef.current?.open) { if (dialogRef.current) showModalDialog(dialogRef.current); } };
  const view = statusView(state, Boolean(api), isSaving);
  const step = status && STEP_AT[status];
  const running = status === "downloading" || status === "installing";
  // The notes come with a newer version; the state that has them names it.
  const showNotes = notes.length > 0 && step !== undefined;
  // Only what goes over the network says so, and the lock is told where the restart is offered.
  const safety = step === 2 ? "lock" : view && api && status !== "unsupported" ? "network" : null;
  const icon = view?.tone === "busy" ? <span className="spinner" aria-hidden="true" />
    : view?.tone === "done" || status === "downloaded" ? <CheckIcon /> : view?.tone === "new" ? <DownloadIcon /> : view?.tone === "error" ? <WarningIcon /> : <InfoIcon />;
  return <>
    {renderTrigger ? renderTrigger(open) : <button className="btn" onClick={open}>{t.update.title}</button>}
    <dialog className="app-info-dialog" ref={dialogRef} aria-labelledby="app-info-title" onClose={onClose}>
      <header className="vault-tool-heading">
        <h2 id="app-info-title">{t.update.title}</h2>
        <button className="icon-btn" type="button" aria-label={t.common.close} data-tooltip={t.common.close} onClick={close}><CloseIcon /></button>
      </header>
      {/* With the notes it scrolls, so the keyboard has to reach it. */}
      <div className="dialog-body update-body" {...(showNotes && { tabIndex: 0, role: "group", "aria-labelledby": "app-info-title" })}>
        <div className="settings-card update-card">
          <div className="update-app">
            <img className="update-app-icon" src="./icon.png" alt="" width={48} height={48} />
            <div>
              <p className="update-app-name">CIPHER VAULT</p>
              {state && <p className="update-versions mono">
                <span><span className="sr-only">{t.update.version}</span>{state.currentVersion}</span>
                {step !== undefined && state.latestVersion && <>
                  <ArrowRightIcon />
                  <span className="update-version-new"><span className="sr-only">{t.update.newVersion} </span>{state.latestVersion}</span>
                </>}
              </p>}
            </div>
          </div>
          {view && <div className={`update-status update-status--${view.tone}`} ref={statusRef} tabIndex={-1}>
            <span className="update-status-icon">{icon}</span>
            <div className="update-status-text" role={view.tone === "error" ? "alert" : "status"}>
              <p className="update-status-title">{view.title}</p>
              {view.note && <p className="update-status-note">{view.note}</p>}
            </div>
            {status === "downloading" && <div className="update-progress">
              <progress aria-label={t.update.progress} max="100" value={state?.progress ?? 0} /><span className="mono" aria-hidden="true">{Math.floor(state?.progress ?? 0)}%</span>
            </div>}
          </div>}
          {step !== undefined && <ol className={`update-steps${running ? " update-steps--running" : ""}`} aria-label={t.update.steps}>
            {STEPS.map((name, index) => <li key={name} className={index < step ? "update-step--done" : undefined} aria-current={index === step ? "step" : undefined}>
              <span className="update-step-mark" aria-hidden="true">{index < step ? <CheckIcon /> : index + 1}</span>
              {t.update.stepNames[name]}{index < step && <span className="sr-only"> {t.update.stepDone}</span>}
            </li>)}
          </ol>}
          {safety && <p className="update-safety">{safety === "lock" ? <><LockIcon /><span>{status === "installing" ? t.update.locked : t.update.locksFirst}</span></>
            : <><InfoIcon /><span>{t.update.network}{t.common.sentenceGap}{t.update.privacy}</span></>}</p>}
        </div>
        {error && <p className="settings-error update-action-error" role="alert"><WarningIcon /><span>{t.update[error]}</span></p>}
        {showNotes && <section className="update-notes" aria-labelledby="app-info-notes">
          <h3 id="app-info-notes">{t.update.notes(state?.latestVersion)}</h3>
          {t.update.notesLanguage && <p className="field-note">{t.update.notesLanguage}</p>}
          <div lang="ja">{notes.map((block, index) => block.kind === "text" ? <p key={index}>{block.text}</p>
            : <ul key={index}>{block.items.map((item, at) => <li key={at}>{item}</li>)}</ul>)}</div>
        </section>}
      </div>
      <footer className="dialog-footer app-info-actions">
        {/* While a step runs, its button stays where it was, so the foot never empties and refills. */}
        {api && (status === "idle" || status === "checking") && <button className="btn btn--primary" disabled={status === "checking"} onClick={() => void run(api.checkForUpdates)}>{t.update.check}</button>}
        {api && (status === "current" || status === "error") && <button className={status === "error" ? "btn btn--primary" : "btn"} onClick={() => void run(api.checkForUpdates)}>{t.update.checkAgain}</button>}
        {api && status === "available" && <button className="btn btn--primary" onClick={() => void run(api.downloadUpdate)}>{t.update.download}</button>}
        {api && status === "downloading" && <button className="btn" onClick={close}>{t.common.close}</button>}
        {api && status === "downloaded" && <button className="btn" onClick={close}>{t.update.later}</button>}
        {api && (status === "downloaded" || status === "installing") && <button className="btn btn--primary" disabled={isSaving || status === "installing"} onClick={() => void run(async () => {
          if (hasUnsavedChanges && !await askDiscard("update")) return;
          // The question was answered here, so the desktop side is told there is nothing left to keep.
          if (await api.installUpdate(false) === false) close();
        })}>{t.update.install}</button>}
        {api && status === "unsupported" && <button className="btn btn--primary" onClick={() => void run(api.openReleasePage)}><ExternalLinkIcon />{t.update.openPage}</button>}
      </footer>
    </dialog>
  </>;
}
