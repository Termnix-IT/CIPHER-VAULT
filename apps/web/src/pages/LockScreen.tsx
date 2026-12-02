import type { FormEvent } from "react";
import { useEffect, useState } from "react";
import { LockIcon } from "../components/Icons";
import { t } from "../lib/i18n";

type LockScreenProps = {
  onDirtyChange: (dirty: boolean) => void;
  isConfigured: boolean;
  /** A vault of the legacy format is in the data folder, which this version cannot open. */
  legacyVaultFound?: boolean;
  isSubmitting: boolean;
  errorMessage: string;
  notice?: string;
  onSubmit: (masterPassword: string) => Promise<void>;
};

export function LockScreen({
  onDirtyChange,
  isConfigured,
  legacyVaultFound = false,
  isSubmitting,
  errorMessage,
  notice = "",
  onSubmit,
}: LockScreenProps) {
  const [masterPassword, setMasterPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [mismatch, setMismatch] = useState(false);
  useEffect(() => { onDirtyChange(Boolean(masterPassword || confirmPassword)); }, [masterPassword, confirmPassword, onDirtyChange]);
  useEffect(() => () => onDirtyChange(false), [onDirtyChange]);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!isConfigured && masterPassword !== confirmPassword) {
      setMismatch(true);
      return;
    }
    await onSubmit(masterPassword);
  }

  const message = mismatch ? t.common.mismatch : errorMessage;

  return (
    <div className="lock-shell">
      <section className="lock-panel">
        <div className="lock-mark"><LockIcon /></div>
        <h1 className="lock-title">CIPHER VAULT</h1>

        {!isConfigured && legacyVaultFound ? <div className="lock-legacy" role="note">
          <p>{t.lock.legacyFound}</p>
          <p>{t.lock.legacySteps}</p>
        </div> : null}

        <form className="cipher-form" onSubmit={handleSubmit}>
          <input
            className="field-input"
            name="master"
            type="password"
            aria-label={t.lock.master}
            placeholder={isConfigured ? t.lock.master : t.lock.masterNew}
            value={masterPassword}
            onChange={(e) => { setMasterPassword(e.target.value); setMismatch(false); }}
            minLength={isConfigured ? undefined : 12}
            autoComplete={isConfigured ? "current-password" : "new-password"}
            autoFocus
          />
          {!isConfigured ? (
            <input
              className="field-input"
              name="confirm"
              type="password"
              aria-label={t.lock.masterAgain}
              placeholder={t.common.again}
              value={confirmPassword}
              onChange={(e) => { setConfirmPassword(e.target.value); setMismatch(false); }}
              minLength={12}
              autoComplete="new-password"
            />
          ) : null}

          {message ? <p className="lock-message lock-message--error" role="alert">{message}</p>
            : notice ? <p className="lock-message lock-message--notice" role="status">{notice}</p> : null}

          <button className="btn btn--primary btn--large btn--block" type="submit" disabled={isSubmitting}>
            {isSubmitting ? (isConfigured ? t.lock.opening : t.lock.creating) : isConfigured ? t.lock.open : t.lock.create}
          </button>
        </form>

        {!isConfigured ? <p className="lock-hint">{t.lock.hint}</p> : null}
      </section>
    </div>
  );
}
