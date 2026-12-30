import type { CopyNotice } from "../pages/VaultDashboard";
import { CheckIcon, InfoIcon, WarningIcon } from "./Icons";

/**
 * The error or the notice at the bottom of the vault screen. A copy notice counts down until the copy is
 * cleared; what was done carries a check, what could not be done yet an information sign, and an error a
 * warning sign, so they differ by more than color.
 */
export function FeedbackToast({ errorMessage, copyNotice }: { errorMessage: string; copyNotice: CopyNotice | null }) {
  const feedback = errorMessage || copyNotice?.text();
  const counting = !errorMessage && (copyNotice?.clearsInMs ?? 0) > 0;
  return <div className="toast-region">
    {feedback && <p key={errorMessage || copyNotice?.id} className={`toast ${errorMessage ? "toast--error" : counting ? "toast--copy" : `toast--copy toast--${copyNotice?.tone}`}`} role={errorMessage ? "alert" : "status"}>
      {errorMessage ? <span className="toast-icon"><WarningIcon /></span>
        : counting ? <svg className="copy-ring" viewBox="0 0 16 16" aria-hidden="true" style={{ ["--clear-ms" as string]: `${copyNotice?.clearsInMs}ms` }}>
          <circle cx="8" cy="8" r="6" /><circle className="copy-ring-remaining" cx="8" cy="8" r="6" pathLength="100" />
        </svg> : <span className="toast-icon">{copyNotice?.tone === "info" ? <InfoIcon /> : <CheckIcon />}</span>}
      {feedback}
    </p>}
  </div>;
}
