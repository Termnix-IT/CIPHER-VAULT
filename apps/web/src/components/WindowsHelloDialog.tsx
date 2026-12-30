import { useEffect, useRef, useState, type FormEvent } from "react";
import { HELLO_MAX_AGE_HOURS, type HelloMaxAgeHours, type WindowsHelloState } from "@password-manager/shared/types";
import { disableHello, enableHello, setHelloMaxAge } from "../lib/api";
import { errorText, t, type LiveText } from "../lib/i18n";
import { showModalDialog } from "../lib/modal";
import { PasswordInput } from "./FieldInput";
import { CheckIcon, CloseIcon, WarningIcon } from "./Icons";

export type WindowsHelloPurpose = "enable" | "change" | "disable";
const ONLY_AT_START = "start";
const DEFAULT_HOURS = 24;
const choiceOf = (hours: HelloMaxAgeHours) => hours === null ? ONLY_AT_START : String(hours);

/**
 * Turns unlocking with Windows Hello on or off, or changes how long it lasts. Each needs the master password;
 * turning it on also asks Windows Hello. App mounts this for one purpose and drops it when the vault locks.
 */
export function WindowsHelloDialog({ purpose, hello, onClose }: { purpose: WindowsHelloPurpose; hello: WindowsHelloState; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const alive = useRef(true);
  const [master, setMaster] = useState("");
  const [choice, setChoice] = useState(choiceOf(hello.state === "on" ? hello.maxAgeHours : DEFAULT_HOURS));
  const [busy, setBusy] = useState(false), [failure, setFailure] = useState<{ cause: unknown } | null>(null);
  const [done, setDone] = useState<LiveText | null>(null);
  const disabling = purpose === "disable";

  useEffect(() => {
    alive.current = true;
    const element = dialog.current, opener = document.activeElement;
    if (element) showModalDialog(element);
    return () => {
      alive.current = false;
      setTimeout(() => {
        if (document.activeElement !== document.body) return;
        // Turning it on or off replaces the buttons, so the one that opened this may be gone.
        if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
        else document.querySelector<HTMLElement>(".settings-hello button")?.focus();
      });
    };
  }, []);
  useEffect(() => { dialog.current?.querySelector<HTMLElement>("[data-first]")?.focus(); }, [done, failure]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    const masterPassword = master;
    const maxAgeHours = choice === ONLY_AT_START ? null : Number(choice) as Exclude<HelloMaxAgeHours, null>;
    // The prompt can stay open for minutes, so the password does not wait in the field.
    setMaster(""); setBusy(true); setFailure(null);
    try {
      if (purpose === "enable") await enableHello({ masterPassword, maxAgeHours });
      else if (purpose === "change") await setHelloMaxAge({ masterPassword, maxAgeHours });
      else await disableHello({ masterPassword });
      if (!alive.current) return;
      setDone(() => () => t.hello.done[purpose]);
    } catch (cause) {
      if (alive.current) setFailure({ cause });
    } finally { if (alive.current) setBusy(false); }
  }

  function close() { if (!busy) onClose(); }

  return <dialog ref={dialog} className="vault-tool-dialog hello-dialog" aria-labelledby="hello-title" onCancel={(event) => { event.preventDefault(); close(); }}>
    <header className="vault-tool-heading"><h2 id="hello-title">{t.hello.titles[purpose]}</h2>
      <button className="icon-btn" type="button" aria-label={t.common.close} data-tooltip={t.common.close} disabled={busy} onClick={close}><CloseIcon /></button></header>
    <div className="dialog-body">
      {!done && <form id="hello-form" className="dialog-form" onSubmit={(event) => { void submit(event); }}>
        <p className="dialog-lead">{t.hello.leads[purpose]}</p>
        {purpose === "enable" && <div className="dialog-notice dialog-notice--warning" role="note"><WarningIcon /><p><strong>{t.hello.risk}</strong>{t.common.sentenceGap}{t.hello.riskNote}</p></div>}
        {!disabling && <>
          <label className="vault-tool-field">{t.hello.age}
            <select className="settings-select" name="hello-age" value={choice} disabled={busy} aria-describedby="hello-age-note" onChange={(event) => setChoice(event.target.value)}>
              {HELLO_MAX_AGE_HOURS.map((hours) => <option key={hours} value={hours}>{t.hello.ageAfter(hours, hours === DEFAULT_HOURS)}</option>)}
              <option value={ONLY_AT_START}>{t.hello.ageStart}</option>
            </select></label>
          <p className="field-note" id="hello-age-note">{t.hello.ageNote}</p>
        </>}
        <label className="vault-tool-field">{t.hello.master}
          <PasswordInput data-first label={t.hello.master} name="hello-master" autoComplete="current-password" maxLength={1048576} required disabled={busy} value={master} onChange={(event) => setMaster(event.target.value)} /></label>
      </form>}
      {(done || failure) && <div className="maintenance-result recovery-key-result">
        {done && <p role="status" className="dialog-result dialog-result--done"><CheckIcon /><span>{done()}</span></p>}
        {failure && <p role="alert" className="dialog-result dialog-result--error"><WarningIcon /><span>{errorText(failure.cause, t.hello.failed)}</span></p>}
      </div>}
    </div>
    <footer className="dialog-footer">
      {done ? <button data-first className="btn btn--primary" type="button" onClick={close}>{t.common.close}</button> : <>
        <button className="btn" type="button" disabled={busy} onClick={close}>{t.common.cancel}</button>
        <button className={`btn ${disabling ? "btn--danger" : "btn--primary"}`} type="submit" form="hello-form" disabled={busy}>{busy ? t.hello.working[purpose] : t.hello.submit[purpose]}</button>
      </>}
    </footer>
  </dialog>;
}
