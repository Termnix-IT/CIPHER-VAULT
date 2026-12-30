import { useEffect, useRef, useState, type FormEvent } from "react";
import type { RecoveryKeyState } from "@password-manager/shared/types";
import { recoverVault } from "../lib/api";
import { errorText, t } from "../lib/i18n";
import { PasswordInput } from "./FieldInput";
import { WarningIcon } from "./Icons";
import { RecoveryKeyField } from "./RecoveryKeyField";

type RecoveryFormProps = {
  recoveryKey: RecoveryKeyState;
  onDirtyChange: (dirty: boolean) => void;
  onBack: () => void;
  onRecovered: () => void;
};

const KEY_ERRORS = new Set<unknown>(["recoveryKeyFormatInvalid", "recoveryKeyLineInvalid", "recoveryKeyRejected"]);
function isKeyError(cause: unknown) { return KEY_ERRORS.has((cause as { code?: unknown } | null | undefined)?.code); }

/** The lock screen's way back in for someone who forgot the master password: the recovery key and a new password. */
export function RecoveryForm({ recoveryKey, onDirtyChange, onBack, onRecovered }: RecoveryFormProps) {
  const form = useRef<HTMLDivElement>(null);
  const [key, setKey] = useState(""), [next, setNext] = useState(""), [again, setAgain] = useState("");
  const [busy, setBusy] = useState(false);
  // The error as it came, so its text follows the display language. null is none.
  const [error, setError] = useState<{ cause: unknown } | null>(null);
  useEffect(() => { onDirtyChange(Boolean(key || next || again)); }, [key, next, again, onDirtyChange]);
  useEffect(() => { form.current?.querySelector<HTMLElement>("[data-first]")?.focus(); }, []);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    if (next !== again) { setError({ cause: { code: "newMasterPasswordMismatch" } }); return; }
    setBusy(true); setError(null);
    try {
      await recoverVault({ recoveryKey: key, newMasterPassword: next, confirmNewMasterPassword: again });
      onRecovered();
    } catch (cause) { setError({ cause }); setBusy(false); }
  }

  if (!recoveryKey.enabled) return <div className="cipher-form" ref={form}>
    <div className="lock-legacy" role="note">
      <p>{t.recoveryKey.unavailable}</p>
      <p>{t.recoveryKey.unavailableNote}</p>
    </div>
    <button data-first className="btn btn--large btn--block" type="button" onClick={onBack}>{t.recoveryKey.back}</button>
  </div>;

  return <div ref={form}>
    <form className="cipher-form" aria-label={t.recoveryKey.recoverTitle} onSubmit={(event) => void submit(event)}>
      <p className="lock-message lock-message--notice">{t.recoveryKey.recoverLead(recoveryKey.keyId ?? "")}</p>
      <RecoveryKeyField label={t.recoveryKey.input} value={key} invalid={isKeyError(error?.cause)} disabled={busy} onChange={(value) => { setKey(value); setError(null); }} />
      <label className="vault-tool-field">{t.recoveryKey.newMaster}
        <PasswordInput className="field-input" name="new-master" label={t.recoveryKey.newMaster} placeholder={t.common.twelveOrMore}
          minLength={12} maxLength={1048576} required disabled={busy} autoComplete="new-password" value={next} onChange={(event) => { setNext(event.target.value); setError(null); }} /></label>
      <label className="vault-tool-field">{t.recoveryKey.newMasterAgain}
        <PasswordInput className="field-input" name="new-master-again" label={t.recoveryKey.newMasterAgain} invalid={(error?.cause as { code?: unknown } | null | undefined)?.code === "newMasterPasswordMismatch"}
          minLength={12} maxLength={1048576} required disabled={busy} autoComplete="new-password" value={again} onChange={(event) => { setAgain(event.target.value); setError(null); }} /></label>
      {error ? <p className="lock-message lock-message--error" role="alert"><WarningIcon /><span>{errorText(error.cause, t.recoveryKey.failed)}</span></p> : null}
      <button className="btn btn--primary btn--large btn--block" type="submit" disabled={busy}>{busy ? t.recoveryKey.recovering : t.recoveryKey.recover}</button>
      <button className="lock-forgot" type="button" disabled={busy} onClick={onBack}>{t.recoveryKey.back}</button>
    </form>
  </div>;
}
