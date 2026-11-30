import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { AppUpdateState } from "@password-manager/shared/types";
import { releaseNotesToText } from "../lib/release-notes";
import { CheckIcon, CloseIcon, DownloadIcon, InfoIcon, WarningIcon } from "./Icons";
import { showModalDialog } from "../lib/modal";
import { askConfirm } from "../lib/confirm";

type StatusView = { tone: "done" | "new" | "busy" | "error" | "quiet"; title: string; note?: string };

/** What the update state means to the user: one line that says where things stand, and what comes next. */
function statusView(state: AppUpdateState | null, hasApi: boolean, isSaving: boolean): StatusView | null {
  if (!hasApi || state?.status === "unsupported") {
    return { tone: "quiet", title: "このバージョンはアプリ内で更新できません", note: "新しいバージョンは、配布ページから入手できます。" };
  }
  if (!state) return null;
  const latest = state.latestVersion ? `バージョン ${state.latestVersion}` : "新しいバージョン";
  switch (state.status) {
    case "idle": return { tone: "quiet", title: "更新はまだ確認していません", note: "「更新を確認」を押すと、新しいバージョンがあるか確かめます。" };
    case "checking": return { tone: "busy", title: "確認しています…" };
    case "current": return { tone: "done", title: "最新のバージョンです" };
    case "available": return { tone: "new", title: `${latest} があります`, note: "ダウンロードしてから、再起動して更新します。" };
    case "downloading": return { tone: "new", title: `${latest} をダウンロードしています` };
    case "downloaded": return { tone: "new", title: "再起動すると更新されます",
      note: isSaving ? "保存が終わると更新できます。" : "更新する前に、保管庫をロックします。" };
    case "installing": return { tone: "busy", title: "更新しています。終わると自動で再起動します" };
    case "error": return { tone: "error", title: "更新できませんでした", note: state.message };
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
  const [error, setError] = useState("");
  const releaseNotes = useMemo(() => releaseNotesToText(state?.releaseNotes ?? ""), [state?.releaseNotes]);
  useEffect(() => {
    if (!api) return;
    let active = true;
    let receivedEvent = false;
    const unsubscribe = api.onUpdateState((next) => { receivedEvent = true; setState(next); });
    void api.getUpdateState().then((next) => { if (active && !receivedEvent) setState(next); })
      .catch(() => { if (active) setError("バージョン情報を取得できませんでした。"); });
    return () => { active = false; unsubscribe(); };
  }, [api]);

  async function run(action: () => Promise<void>) {
    setError("");
    try { await action(); }
    catch { setError("うまくいきませんでした。もう一度お試しください。"); }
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
    {renderTrigger ? renderTrigger(open) : <button className="btn" onClick={open}>バージョンと更新</button>}
    <dialog className="app-info-dialog" ref={dialogRef} aria-labelledby="app-info-title" onClose={onClose}>
      <header className="vault-tool-heading">
        <h2 id="app-info-title">バージョンと更新</h2>
        <button className="icon-btn" type="button" aria-label="閉じる" data-tooltip="閉じる" onClick={close}><CloseIcon /></button>
      </header>
      <div className="dialog-body">
        <div className="about-hero">
          <img className="about-icon" src="./icon.png" alt="" width={56} height={56} />
          <div>
            <p className="about-name">CIPHER VAULT</p>
            {state && <p className="about-version">バージョン<span className="mono">{state.currentVersion}</span></p>}
          </div>
        </div>
        {view && <section className={`update-status update-status--${view.tone}`} role={view.tone === "error" ? "alert" : undefined} aria-live={view.tone === "error" ? undefined : "polite"} aria-label="更新の状況">
          <span className="update-status-icon">{icon}</span>
          <div>
            <p className="update-status-title">{view.title}</p>
            {view.note && <p className="update-status-note">{view.note}</p>}
            {status === "downloading" && <div className="update-progress">
              <progress aria-label="ダウンロードの進み具合" max="100" value={state?.progress ?? 0} /><span className="mono">{Math.floor(state?.progress ?? 0)}%</span>
            </div>}
          </div>
        </section>}
        {showNotes && <section className="about-section" aria-labelledby="app-info-notes">
          <h3 className="dialog-section-title" id="app-info-notes">{state?.latestVersion ? `${state.latestVersion} の変更内容` : "変更内容"}</h3>
          <p className="about-notes">{releaseNotes}</p>
        </section>}
        {error && <p className="settings-error about-dialog-error" role="alert">{error}</p>}
      </div>
      <footer className="dialog-footer dialog-footer--split">
        <p className="dialog-footer-meta"><span>更新の確認ではGitHubに接続します。</span><span>保管庫の中身は送りません。</span></p>
        <div className="app-info-actions dialog-actions">
          {api && status && ["idle", "current", "error"].includes(status) && <button className="btn" onClick={() => void run(api.checkForUpdates)}>更新を確認</button>}
          {api && status === "available" && <button className="btn btn--primary" onClick={() => void run(api.downloadUpdate)}>ダウンロード</button>}
          {api && status === "downloaded" && <>
            <button className="btn" onClick={close}>あとで</button>
            <button className="btn btn--primary" disabled={isSaving} onClick={() => void run(async () => {
              if (hasUnsavedChanges && !await askConfirm({
                title: "保存していない変更があります",
                message: "変更を破棄して更新しますか？保存する場合は「編集に戻る」を選び、保存してからもう一度更新してください。",
                confirmLabel: "破棄して更新",
                cancelLabel: "編集に戻る"
              })) return;
              // The question was answered here, so the desktop side is told there is nothing left to keep.
              if (await api.installUpdate(false) === false) close();
            })}>再起動して更新</button>
          </>}
          {api && status === "unsupported" && <button className="btn" onClick={() => void run(api.openReleasePage)}>ダウンロードページを開く</button>}
        </div>
      </footer>
    </dialog>
  </>;
}
