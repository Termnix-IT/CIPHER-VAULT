import { forwardRef, useEffect, useId, useRef, useState, type ComponentPropsWithoutRef, type FocusEvent, type FormEvent, type ReactElement, type ReactNode } from "react";
import { t } from "../lib/i18n";
import { EyeIcon, WarningIcon } from "./Icons";

type Control = HTMLInputElement | HTMLTextAreaElement;
type Problem = { kind: "required" | "checkbox" | "badValue" } | { kind: "tooShort"; minimum: number };
export type Visibility = "hidden" | "armed" | "visible";
/** How long the first press on the eye waits for the second one. */
const ARMED_MS = 3000;

function problemOf(control: Control): Problem {
  const { validity } = control;
  if (validity.valueMissing) return { kind: control.type === "checkbox" ? "checkbox" : "required" };
  if (validity.tooShort) return { kind: "tooShort", minimum: control.minLength };
  return { kind: "badValue" };
}
const problemText = (problem: Problem) => problem.kind === "tooShort" ? t.validation.tooShort(problem.minimum) : t.validation[problem.kind];

/**
 * Shows what the form's own check found under the field, in the app's words and colors. The browser's
 * balloon is not used: it covers the next field, and WebView2 writes it in Windows' language. The first
 * field with a problem takes the focus, as it does with the balloon. `invalid` marks the field for a
 * problem found elsewhere, such as a refused password, whose message its form shows.
 */
export function useFieldCheck(value: unknown, invalid = false, describedBy?: string): { control: object; message: ReactNode } {
  const id = useId();
  const [problem, setProblem] = useState<Problem | null>(null);
  useEffect(() => { setProblem(null); }, [value]);
  // A dialog keeps its fields while it is closed, and an empty one has no change to clear its message.
  useEffect(() => {
    if (!problem) return;
    const closed = (event: Event) => { if (event.target instanceof Element && event.target.contains(document.getElementById(id))) setProblem(null); };
    document.addEventListener("close", closed, true);
    return () => document.removeEventListener("close", closed, true);
  }, [problem, id]);
  return {
    control: {
      "aria-invalid": invalid || problem !== null || undefined,
      "aria-describedby": [describedBy, problem && id].filter(Boolean).join(" ") || undefined,
      onInvalid: (event: FormEvent<Control>) => {
        event.preventDefault();
        const control = event.currentTarget;
        setProblem(problemOf(control));
        if (control.form?.querySelector("input:invalid, textarea:invalid") === control) control.focus();
      },
      // A half-typed date that is emptied again changes no value, so leaving the field looks once more.
      onBlur: (event: FocusEvent<Control>) => { if (event.currentTarget.validity.valid) setProblem(null); }
    },
    // Many fields sit inside their label, where a click on the message would press the control, such as a checkbox.
    message: problem && <span className="field-error" id={id} role="alert" onClick={(event) => event.preventDefault()}><WarningIcon /><span>{problemText(problem)}</span></span>
  };
}

type FieldInputProps = Omit<ComponentPropsWithoutRef<"input">, "onInvalid" | "onBlur" | "aria-invalid"> & {
  invalid?: boolean;
  /** Draws something around the input, such as the eye; the message stays outside it. */
  wrap?: (input: ReactElement) => ReactNode;
};

/** An input that shows its own problem under itself. */
export const FieldInput = forwardRef<HTMLInputElement, FieldInputProps>(function FieldInput({ invalid, wrap, "aria-describedby": describedBy, ...props }, ref) {
  const { control, message } = useFieldCheck(props.type === "checkbox" ? props.checked : props.value, invalid, describedBy);
  const input = <input {...props} {...control} ref={ref} />;
  return <>{wrap ? wrap(input) : input}{message}</>;
});

/** The eye beside a secret. It shows it on the second press within three seconds, so one stray click never does. */
export function RevealButton({ label, state, disabled, onPress, onDisarm }: {
  label: string; state: Visibility; disabled: boolean;
  onPress: () => void;
  /** The first press was not followed by a second one. */
  onDisarm: () => void;
}) {
  const hintId = useId();
  useEffect(() => {
    if (state !== "armed") return;
    const timer = window.setTimeout(onDisarm, ARMED_MS);
    return () => window.clearTimeout(timer);
  }, [state]);
  const name = state === "visible" ? t.editor.hide(label) : t.editor.show(label);
  return <span className="password-visibility-wrap">
    <button className={`icon-btn password-visibility-btn ${state === "armed" ? "password-visibility-btn--armed" : ""}`} type="button" disabled={disabled}
      aria-label={name} aria-pressed={state === "visible"} aria-describedby={hintId} data-tooltip={name}
      onKeyDown={(event) => {
        // Holding a key must never count as the two deliberate activations needed to reveal.
        if (event.repeat && (event.key === "Enter" || event.key === " ")) event.preventDefault();
      }}
      onBlur={() => { if (state === "armed") onDisarm(); }} onClick={onPress}>
      <EyeIcon crossed={state === "visible"} />
    </button>
    <span id={hintId} className="password-visibility-hint" role="status">{state === "armed" ? t.editor.showAgain : ""}</span>
  </span>;
}
export const nextVisibility = (state: Visibility): Visibility => state === "armed" ? "visible" : state === "visible" ? "hidden" : "armed";

/**
 * A password being typed outside the item form: the lock screen and the dialogs. It follows the item form's
 * rules, so a shown password is hidden again as soon as it changes or is sent, and also when its dialog
 * closes or the window goes to the tray. Shown or not, it gives nothing to the clipboard, where this app
 * could not clear it.
 */
export const PasswordInput = forwardRef<HTMLInputElement, Omit<FieldInputProps, "type" | "wrap" | "aria-label"> & { label: string; sending?: boolean }>(
  function PasswordInput({ label, sending = false, disabled = false, ...props }, ref) {
    const [visibility, setVisibility] = useState<Visibility>("hidden");
    const box = useRef<HTMLSpanElement>(null);
    const held = disabled || sending;
    useEffect(() => { setVisibility("hidden"); }, [props.value, held]);
    useEffect(() => {
      const hide = () => setVisibility("hidden");
      const form = box.current?.closest("form"), dialog = box.current?.closest("dialog");
      form?.addEventListener("submit", hide);
      dialog?.addEventListener("close", hide);
      window.addEventListener("cipher-vault-concealed", hide);
      return () => {
        form?.removeEventListener("submit", hide);
        dialog?.removeEventListener("close", hide);
        window.removeEventListener("cipher-vault-concealed", hide);
      };
    }, []);
    return <FieldInput {...props} ref={ref} type={visibility === "visible" && !held ? "text" : "password"} disabled={disabled} aria-label={label} spellCheck={false}
      onCopy={(event) => event.preventDefault()} onCut={(event) => event.preventDefault()} onDragStart={(event) => event.preventDefault()}
      wrap={(input) => <span className="password-input-wrap" ref={box}>{input}
        <RevealButton label={label} state={visibility} disabled={held} onPress={() => setVisibility(nextVisibility)}
          onDisarm={() => setVisibility((current) => current === "armed" ? "hidden" : current)} />
      </span>} />;
  });
