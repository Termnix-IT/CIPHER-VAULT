import { t } from "./index";

type Control = HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement;
const isControl = (target: EventTarget | null): target is Control =>
  target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement || target instanceof HTMLSelectElement;

function textFor(control: Control): string {
  const { validity } = control;
  if (validity.valueMissing) return control.type === "checkbox" ? t.validation.checkbox : t.validation.required;
  if (validity.tooShort) return t.validation.tooShort((control as HTMLInputElement).minLength);
  return validity.valid ? "" : t.validation.badValue;
}

/**
 * WebView2 writes its own form messages in Windows' language, whatever the app's. This puts the app's
 * words in their place. A message set this way also counts as an error of the field, so it is taken
 * back on input, and before each attempt to submit (Enter in a field clicks the submit button too).
 */
export function installValidationTexts() {
  document.addEventListener("invalid", (event) => {
    if (!isControl(event.target)) return;
    event.target.setCustomValidity("");
    event.target.setCustomValidity(textFor(event.target));
  }, true);
  const clear = (control: Element | EventTarget | null) => { if (isControl(control)) control.setCustomValidity(""); };
  for (const name of ["input", "change"]) document.addEventListener(name, (event) => clear(event.target), true);
  document.addEventListener("click", (event) => {
    const button = event.target instanceof Element ? event.target.closest<HTMLButtonElement>('button[type="submit"], input[type="submit"]') : null;
    for (const control of button?.form?.elements ?? []) clear(control);
  }, true);
}
