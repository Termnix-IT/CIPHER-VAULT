import type { FormEvent } from "react";
import { useEffect, useState } from "react";
import type { RecoveryKeyState, WindowsHelloState } from "@password-manager/shared/types";
import { PasswordInput } from "../components/FieldInput";
import { CheckIcon, FaceScanIcon, LockIcon, WarningIcon } from "../components/Icons";
import { RecoveryForm } from "../components/RecoveryForm";
import { t } from "../lib/i18n";

type LockScreenProps = {
  onDirtyChange: (dirty: boolean) => void;
  isConfigured: boolean;
  /** A vault of the legacy format is in the data folder, which this version cannot open. */
  legacyVaultFound?: boolean;
  /** Whether a recovery key can open this vault; without it the way back is not offered. */
  recoveryKey?: RecoveryKeyState;
  hello?: WindowsHelloState;
  /** Windows Hello is asking. The master password still opens the vault meanwhile. */
  isHelloAsking: boolean;
  onHello: () => Promise<void>;
  isSubmitting: boolean;
  errorMessage: string;
  /** The error is about the master password itself, so its field is marked too. */
  passwordRefused?: boolean;
  notice?: string;
  onSubmit: (masterPassword: string) => Promise<void>;
};

export function LockScreen({
  onDirtyChange,
  isConfigured,
  legacyVaultFound = false,
  recoveryKey,
  hello,
  isHelloAsking,
  onHello,
  isSubmitting,
  errorMessage,
  passwordRefused = false,
  notice = "",
  onSubmit,
}: LockScreenProps) {
  const [masterPassword, setMasterPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [mismatch, setMismatch] = useState(false);
  // The password was changed after the refusal, which was about the one before.
  const [edited, setEdited] = useState(false);
  const [recovering, setRecovering] = useState(false);
  // Shown until the next attempt to unlock.
  const [recovered, setRecovered] = useState(false);
  useEffect(() => { if (!recovering) onDirtyChange(Boolean(masterPassword || confirmPassword)); }, [recovering, masterPassword, confirmPassword, onDirtyChange]);
  useEffect(() => () => onDirtyChange(false), [onDirtyChange]);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!isConfigured && masterPassword !== confirmPassword) {
      setMismatch(true);
      return;
    }
    setRecovered(false); setEdited(false);
    await onSubmit(masterPassword);
  }

  function leaveRecovery(done: boolean) { setRecovering(false); setRecovered(done); }

  const message = mismatch ? t.common.mismatch : recovered || (passwordRefused && edited) ? "" : errorMessage;
  const recovery = recovering && isConfigured ? recoveryKey : undefined;

  return (
    <div className="lock-shell">
      <section className={`lock-panel${recovery?.enabled ? " lock-panel--recovery" : ""}`}>
        <div className="lock-mark"><LockIcon /></div>
        <h1 className="lock-title">CIPHER VAULT</h1>

        {!isConfigured && legacyVaultFound ? <div className="lock-legacy" role="note">
          <p>{t.lock.legacyFound}</p>
          <p>{t.lock.legacySteps}</p>
        </div> : null}

        {recovery ? <RecoveryForm recoveryKey={recovery} onDirtyChange={onDirtyChange} onBack={() => leaveRecovery(false)} onRecovered={() => leaveRecovery(true)} />
        : <form className="cipher-form" onSubmit={handleSubmit}>
          {recovered ? <p className="lock-recovered" role="status"><CheckIcon /><span>{t.recoveryKey.recovered}</span></p> : null}
          {/* A new password is typed under a heading that stays, with its one rule beside it; an existing one needs no more than the placeholder. */}
          {!isConfigured ? <p className="lock-field-head"><label htmlFor="lock-master">{t.lock.master}</label><span id="lock-master-rule">{t.common.twelveOrMore}</span></p> : null}
          <PasswordInput
            className="field-input"
            id="lock-master"
            name="master"
            label={t.lock.master}
            sending={isSubmitting}
            invalid={passwordRefused && Boolean(message)}
            placeholder={isConfigured ? t.lock.master : undefined}
            aria-describedby={isConfigured ? undefined : "lock-master-rule"}
            value={masterPassword}
            onChange={(e) => { setMasterPassword(e.target.value); setMismatch(false); if (!isSubmitting) setEdited(true); }}
            required={!isConfigured}
            minLength={isConfigured ? undefined : 12}
            autoComplete={isConfigured ? "current-password" : "new-password"}
            autoFocus
          />
          {!isConfigured ? <>
            <p className="lock-field-head"><label htmlFor="lock-confirm">{t.lock.masterAgain}</label></p>
            <PasswordInput
              className="field-input"
              id="lock-confirm"
              name="confirm"
              label={t.lock.masterAgain}
              sending={isSubmitting}
              invalid={mismatch}
              value={confirmPassword}
              onChange={(e) => { setConfirmPassword(e.target.value); setMismatch(false); }}
              required
              minLength={12}
              autoComplete="new-password"
            />
            <p className="lock-hint"><WarningIcon /><span>{t.lock.hint}</span></p>
          </> : null}

          {message ? <p className="lock-message lock-message--error" role="alert"><WarningIcon /><span>{message}</span></p>
            : notice && !recovered ? <p className="lock-message lock-message--notice" role="status">{notice}</p> : null}
          {isConfigured && hello && (hello.state === "invalid" || (hello.state === "on" && !hello.ready))
            ? <p className="lock-message lock-message--notice">{hello.state === "on" ? t.lock.helloLater : t.lock.helloInvalid}</p> : null}

          <button className="btn btn--primary btn--large btn--block" type="submit" disabled={isSubmitting}>
            {isSubmitting ? (isConfigured ? t.lock.opening : t.lock.creating) : isConfigured ? t.lock.open : t.lock.create}
          </button>
          {isConfigured && hello?.state === "on" && hello.ready ? <button className="btn btn--large btn--block lock-hello" type="button" disabled={isSubmitting || isHelloAsking} aria-busy={isHelloAsking}
            onClick={() => { setRecovered(false); void onHello(); }}><FaceScanIcon />{isHelloAsking ? t.lock.helloAsking : t.lock.hello}</button> : null}
          {isConfigured && recoveryKey ? <button className="lock-forgot" type="button" disabled={isSubmitting}
            onClick={() => { setMasterPassword(""); setRecovered(false); setRecovering(true); }}>{t.lock.forgot}</button> : null}
        </form>}

      </section>
    </div>
  );
}
