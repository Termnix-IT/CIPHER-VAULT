import { Fragment, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import type { DragEvent as ReactDragEvent, FormEvent, ReactNode } from "react";
import type { FinancialExtraSecret, VaultEntry, VaultEntryType, VaultEntryUpsertPayload } from "@password-manager/shared/types";
import { CheckIcon, CloseIcon, CopyIcon, ExternalLinkIcon, EyeIcon, TrashIcon } from "./Icons";
import { entryTypeLabel } from "../lib/entry-list";
import { askConfirm } from "../lib/confirm";
import { t } from "../lib/i18n";

export { entryTypeLabel };

type Draft = {
  type: VaultEntryType; serviceName: string; loginId: string; password: string; url: string; group: string; tags: string; notes: string;
  apiKey: string; keyId: string; expiresOn: string; cardNumber: string; cardholder: string; expiryMonth: string; securityCode: string;
  tradingPassword: string; extraSecrets: FinancialExtraSecret[];
};
type DraftText = Exclude<keyof Draft, "type" | "extraSecrets">;
type DraftSecret = "password" | "apiKey" | "cardNumber" | "securityCode" | "tradingPassword";
type SecretField = DraftSecret | `extra-${number}`;
type Visibility = "hidden" | "armed" | "visible";
type DragField = "loginId" | "password";
/** How long a value is held still before it can be dragged, and how far the pointer may wander meanwhile. */
const DRAG_HOLD_MS = 500;
const DRAG_SLOP_PX = 4;

type EntryEditorProps = {
  entry: VaultEntry | null;
  isEditing: boolean;
  busy: boolean;
  isSaving: boolean;
  isGenerating: boolean;
  onDirtyChange: (dirty: boolean) => void;
  onGenerate: () => Promise<string>;
  onCopy: (text: string, label: string) => Promise<void>;
  onSave: (payload: VaultEntryUpsertPayload) => Promise<void>;
  onDelete?: () => void;
  onCancel: () => void;
  /** Opens the saved entry's URL in the browser. The URL is read from the vault, not from this form. */
  onOpenUrl?: () => void;
  /** Drags the saved password into another app. The vault's value is used, never one from this form. */
  onDragPassword?: () => Promise<void>;
  /** Called when a value was dragged before it was held long enough, to say how it is done. */
  onDragTooSoon?: () => void;
  /** The compact view: the values used to sign in, without the group, tags and notes. */
  compact?: boolean;
};

const TYPES: VaultEntryType[] = ["login", "apiKey", "creditCard", "financial"];
const MAX_EXTRA_SECRETS = 8;

function hiddenSecrets(): Record<SecretField, Visibility> {
  return { password: "hidden", apiKey: "hidden", cardNumber: "hidden", securityCode: "hidden", tradingPassword: "hidden" };
}
function toDraft(entry: VaultEntry | null, type: VaultEntryType = "login"): Draft {
  const financial = entry?.type === "financial" ? entry.financial : null;
  return { type: entry?.type ?? type, serviceName: entry?.serviceName ?? "", loginId: financial?.loginId ?? entry?.loginId ?? "", password: financial?.loginPassword ?? entry?.password ?? "",
    tradingPassword: financial?.tradingPassword ?? "", extraSecrets: financial?.extraSecrets ?? [],
    url: entry?.url ?? "", group: entry?.group ?? "", tags: entry?.tags.join(", ") ?? "", notes: entry?.notes ?? "",
    apiKey: entry?.type === "apiKey" ? entry.apiKey.key : "", keyId: entry?.type === "apiKey" ? entry.apiKey.keyId : "",
    expiresOn: entry?.type === "apiKey" ? entry.apiKey.expiresOn ?? "" : "",
    cardNumber: entry?.type === "creditCard" ? entry.card.number : "", cardholder: entry?.type === "creditCard" ? entry.card.cardholder : "",
    expiryMonth: entry?.type === "creditCard" ? entry.card.expiryMonth ?? "" : "", securityCode: entry?.type === "creditCard" ? entry.card.securityCode : "" };
}

export function EntryEditor({ entry, isEditing, busy, isSaving, isGenerating, onDirtyChange, onGenerate, onCopy, onSave, onDelete, onCancel, onOpenUrl, onDragPassword, onDragTooSoon, compact = false }: EntryEditorProps) {
  const [initial, setInitial] = useState(() => toDraft(entry));
  const [draft, setDraft] = useState(initial);
  const [copiedLabel, setCopiedLabel] = useState<string | null>(null);
  const [showExtras, setShowExtras] = useState(() => Boolean(entry && (entry.group || entry.tags.length || entry.notes)));
  const copyRequest = useRef(0), draftEpoch = useRef(0);
  const [visibility, setVisibility] = useState(hiddenSecrets);
  const [draggingPassword, setDraggingPassword] = useState(false);
  const [draggingLoginId, setDraggingLoginId] = useState(false);
  // A value is dragged only after it was held still (dragSource): the press shown, and the one in progress.
  const [press, setPress] = useState<{ field: DragField; phase: "pressing" | "lifted" } | null>(null);
  const hold = useRef<{ field: DragField; entryId: string | undefined; x: number; y: number; ready: boolean; timer: number } | null>(null);
  const alive = useRef(true);
  const fieldId = useId();
  const editing = isEditing || !entry;
  const dirty = editing && (Object.keys(initial) as (keyof Draft)[]).some((key) => key === "extraSecrets"
    ? JSON.stringify(draft.extraSecrets) !== JSON.stringify(initial.extraSecrets) : draft[key] !== initial[key]);

  useEffect(() => {
    const next = toDraft(entry);
    setInitial(next); setDraft(next); setVisibility(hiddenSecrets());
    setShowExtras(Boolean(next.group || next.tags || next.notes));
    setCopiedLabel(null); copyRequest.current++; draftEpoch.current++; endHold(); setDraggingLoginId(false);
  }, [entry, editing]);
  useEffect(() => { onDirtyChange(dirty); }, [dirty, onDirtyChange]);
  useEffect(() => { alive.current = true; return () => { alive.current = false; draftEpoch.current++; copyRequest.current++; onDirtyChange(false); }; }, [onDirtyChange]);
  useEffect(() => {
    if (!copiedLabel) return;
    const timer = window.setTimeout(() => setCopiedLabel(null), 1600);
    return () => window.clearTimeout(timer);
  }, [copiedLabel]);
  useEffect(() => { if (busy || isGenerating) { setVisibility(hiddenSecrets()); endHold(); } }, [busy, isGenerating]);
  // Letting go of the main button, or leaving the window, ends a hold that did not become a drag, and so does
  // moving away before it is ready, also off the value. A hold that is ready is left for the drag it allows.
  // Set up as the press is drawn, so that a movement right after it is not missed.
  const holding = press !== null;
  useLayoutEffect(() => {
    if (!holding) return;
    const end = () => endHold();
    const cancel = () => { if (!hold.current?.ready) endHold(); };
    const move = (event: PointerEvent) => {
      const current = hold.current;
      if (!current) return;
      if (!(event.buttons & 1)) endHold();
      else if (!current.ready && Math.hypot(event.clientX - current.x, event.clientY - current.y) > DRAG_SLOP_PX) endHold();
    };
    window.addEventListener("pointerup", end, true); window.addEventListener("blur", end);
    window.addEventListener("pointercancel", cancel, true); window.addEventListener("pointermove", move, true);
    return () => {
      window.removeEventListener("pointerup", end, true); window.removeEventListener("blur", end);
      window.removeEventListener("pointercancel", cancel, true); window.removeEventListener("pointermove", move, true);
    };
  }, [holding]);
  useEffect(() => () => { if (hold.current) window.clearTimeout(hold.current.timer); }, []);
  const armedField = (Object.keys(visibility) as SecretField[]).find((key) => visibility[key] === "armed");
  useEffect(() => {
    if (!armedField) return;
    const timer = window.setTimeout(() => setVisibility((current) => ({ ...current, [armedField]: current[armedField] === "armed" ? "hidden" : current[armedField] })), 3000);
    return () => window.clearTimeout(timer);
  }, [armedField]);

  // A revealed secret leaves the screen only by a copy or its handle. A selection can begin outside the
  // value and reach over it, so no text on the page is dragged while a secret is shown.
  const secretShown = Object.values(visibility).includes("visible");
  useEffect(() => {
    if (!secretShown) return;
    const refuse = (event: DragEvent) => {
      if (!(event.target instanceof Element && event.target.closest(".drag-source"))) event.preventDefault();
    };
    window.addEventListener("dragstart", refuse, true);
    return () => window.removeEventListener("dragstart", refuse, true);
  }, [secretShown]);

  // A password dragged back over this window is not accepted anywhere in it (apps/desktop/src/password_drag.rs).
  useEffect(() => {
    if (!draggingPassword) return;
    const refuse = (event: DragEvent) => {
      event.preventDefault();
      if (event.dataTransfer) event.dataTransfer.dropEffect = "none";
    };
    const names = ["dragenter", "dragover", "drop"] as const;
    for (const name of names) window.addEventListener(name, refuse, true);
    return () => { for (const name of names) window.removeEventListener(name, refuse, true); };
  }, [draggingPassword]);

  function change(key: DraftText, value: string) {
    draftEpoch.current++; copyRequest.current++;
    setDraft((current) => ({ ...current, [key]: value })); setVisibility(hiddenSecrets()); setCopiedLabel(null);
  }
  function changeExtraSecrets(update: (secrets: FinancialExtraSecret[]) => FinancialExtraSecret[]) {
    draftEpoch.current++; copyRequest.current++;
    setDraft((current) => ({ ...current, extraSecrets: update(current.extraSecrets) })); setVisibility(hiddenSecrets()); setCopiedLabel(null);
  }
  function changeExtraSecret(index: number, patch: Partial<FinancialExtraSecret>) {
    changeExtraSecrets((secrets) => secrets.map((secret, position) => position === index ? { ...secret, ...patch } : secret));
  }
  async function changeType(type: VaultEntryType) {
    if (entry || busy || isGenerating || type === draft.type) return;
    const hasSpecificValues = draft.extraSecrets.length > 0 || [draft.loginId, draft.password, draft.tradingPassword, draft.apiKey, draft.keyId, draft.expiresOn, draft.cardNumber, draft.cardholder, draft.expiryMonth, draft.securityCode].some(Boolean);
    const epoch = draftEpoch.current;
    if (hasSpecificValues && (!await askConfirm({
      title: t.editor.typeChangeTitle,
      message: t.editor.typeChangeMessage,
      confirmLabel: t.editor.typeChangeConfirm
    }) || epoch !== draftEpoch.current)) return;
    draftEpoch.current++; copyRequest.current++;
    setDraft((current) => ({ ...toDraft(null, type), serviceName: current.serviceName, url: current.url, group: current.group, tags: current.tags, notes: current.notes }));
    setVisibility(hiddenSecrets()); setCopiedLabel(null);
  }
  async function generate() {
    const epoch = draftEpoch.current;
    setVisibility(hiddenSecrets());
    try { const value = await onGenerate(); if (alive.current && epoch === draftEpoch.current) change("password", value); }
    catch { /* The app displays the operation error. */ }
  }
  async function copy(value: string, label: string) {
    const request = ++copyRequest.current;
    setCopiedLabel(null);
    try {
      await onCopy(value, label);
      if (alive.current && request === copyRequest.current) setCopiedLabel(label);
    } catch { /* The app displays the operation error; do not show success feedback. */ }
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); if (!editing || busy || isGenerating) return;
    setVisibility(hiddenSecrets());
    const common = { serviceName: draft.serviceName, url: draft.url, notes: draft.notes,
      tags: draft.tags.split(",").map((tag) => tag.trim()).filter(Boolean), group: draft.group.trim() || undefined };
    const payload: VaultEntryUpsertPayload = draft.type === "apiKey"
      ? { ...common, type: "apiKey", apiKey: { key: draft.apiKey, keyId: draft.keyId, expiresOn: draft.expiresOn || undefined } }
      : draft.type === "creditCard"
        ? { ...common, type: "creditCard", card: { number: draft.cardNumber, cardholder: draft.cardholder, expiryMonth: draft.expiryMonth || undefined, securityCode: draft.securityCode } }
        : draft.type === "financial"
          ? { ...common, type: "financial", financial: { loginId: draft.loginId, loginPassword: draft.password, tradingPassword: draft.tradingPassword, extraSecrets: draft.extraSecrets } }
          : { ...common, loginId: draft.loginId, password: draft.password };
    try { await onSave(payload); }
    catch { /* Keep the draft open; the app displays the save error. */ }
  }
  function field(key: DraftText, label: string, required = false, inputType = "text", placeholder?: string) {
    return <label className="editor-field"><span className="form-label">{label}{required && <span className="form-required" aria-hidden="true">{t.common.required}</span>}</span>
      <input className="form-input" type={inputType} value={draft[key]} required={required} disabled={busy || isGenerating}
        placeholder={placeholder ?? (inputType === "month" ? "YYYY-MM" : inputType === "date" ? "YYYY-MM-DD" : undefined)}
        autoFocus={key === "serviceName"} autoComplete="off" onChange={(event) => change(key, event.target.value)} />
      <span />
    </label>;
  }
  function copyButton(value: string, label: string) {
    const copied = copiedLabel === label;
    return <button className={`icon-btn copy-btn ${copied ? "copy-btn--copied" : ""}`} type="button" disabled={!value || busy}
      aria-label={t.common.copy(label)} data-tooltip={copied ? t.editor.copied : t.common.copy(label)}
      onClick={() => { void copy(value, label); }}>
      {copied ? <CheckIcon /> : <CopyIcon />}
    </button>;
  }
  function secretToggle(key: SecretField, label: string, dragging = false) {
    const state = visibility[key] ?? "hidden"; // Extra secrets have no entry until first toggled.
    const hintId = `${fieldId}-${key}-hint`;
    return <span className="password-visibility-wrap">
      <button className="icon-btn password-visibility-btn" type="button" disabled={busy || isGenerating || dragging}
        aria-label={state === "visible" ? t.editor.hide(label) : t.editor.show(label)}
        aria-pressed={state === "visible"} aria-describedby={hintId}
        data-tooltip={state === "visible" ? t.editor.hide(label) : t.editor.show(label)}
        onKeyDown={(event) => {
          // Holding a key must never count as the two deliberate activations needed to reveal.
          if (event.repeat && (event.key === "Enter" || event.key === " ")) event.preventDefault();
        }}
        onBlur={() => setVisibility((current) => ({ ...current, [key]: current[key] === "armed" ? "hidden" : current[key] }))}
        onClick={() => setVisibility((current) => {
          const next = { ...current };
          for (const field of Object.keys(next) as SecretField[]) if (next[field] === "armed") next[field] = "hidden";
          next[key] = current[key] === "armed" ? "visible" : current[key] === "visible" ? "hidden" : "armed";
          return next;
        })}>
        <EyeIcon crossed={state === "visible"} />
      </button>
      <span id={hintId} className="password-visibility-hint" role="status">{state === "armed" ? t.editor.showAgain : ""}</span>
    </span>;
  }
  function extraSecretInput(secret: FinancialExtraSecret, index: number) {
    const key = `extra-${index}` as const;
    const label = secret.label.trim() || t.editor.extraSecret(index + 1);
    return <div className="editor-field editor-extra-secret" key={index}>
      <input className="form-input" aria-label={t.editor.extraSecretName(index + 1)} placeholder={t.editor.namePlaceholder} required disabled={busy || isGenerating}
        autoComplete="off" value={secret.label} onChange={(event) => changeExtraSecret(index, { label: event.target.value })} />
      <div className="password-input-wrap">
        <input className="form-input" aria-label={t.editor.valueOf(label)} type={visibility[key] === "visible" ? "text" : "password"}
          autoComplete="new-password" spellCheck={false} required disabled={busy || isGenerating}
          value={secret.value} onChange={(event) => changeExtraSecret(index, { value: event.target.value })} />
        {secretToggle(key, label)}
      </div>
      <span className="field-actions">
        <button className="icon-btn" type="button" aria-label={t.editor.remove(label)} data-tooltip={t.editor.remove(label)} disabled={busy || isGenerating}
          onClick={() => changeExtraSecrets((secrets) => secrets.filter((_secret, position) => position !== index))}><CloseIcon /></button>
      </span>
    </div>;
  }
  function secretInput(key: DraftSecret, label: string, required = false) {
    const id = `${fieldId}-${key}`;
    return <div className="editor-field"><label className="form-label" htmlFor={id}>{label}{required && <span className="form-required" aria-hidden="true">{t.common.required}</span>}</label>
      <div className="password-input-wrap">
        <input id={id} className="form-input" type={visibility[key] === "visible" ? "text" : "password"}
          autoComplete="new-password" spellCheck={false} required={required} disabled={busy || isGenerating}
          value={draft[key]} onChange={(event) => change(key, event.target.value)} />
        {secretToggle(key, label)}
      </div>
      <span className="field-actions">
        {key === "password" ? <button className="btn btn--small" type="button" disabled={busy || isGenerating} onClick={() => void generate()}>{isGenerating ? t.editor.generating : t.editor.generate}</button>
          : copyButton(draft[key], label)}
      </span>
    </div>;
  }
  function endHold() {
    if (hold.current) window.clearTimeout(hold.current.timer);
    hold.current = null; setPress(null);
  }
  function startHold(field: DragField, x: number, y: number) {
    endHold();
    const timer = window.setTimeout(() => {
      if (hold.current?.field !== field) return;
      hold.current.ready = true;
      window.getSelection()?.removeAllRanges();
      setPress({ field, phase: "lifted" });
    }, DRAG_HOLD_MS);
    hold.current = { field, entryId: entry?.id, x, y, ready: false, timer };
    setPress({ field, phase: "pressing" });
  }
  /**
   * The value itself is dragged into another app's field, such as a browser's sign-in form. It has to be
   * held still for a moment first, so a click or a quick sweep over it never starts a drag: it shrinks
   * while held, lifts once it is ready, and only then follows the pointer. Only the login ID of a login
   * offers this: a dragged value is handed to every window the pointer crosses and can land in a search
   * box or chat, so account numbers stay with the expiring copy. A login's password is dragged only when
   * the settings allow it, and then by the desktop app (startPasswordDrag).
   */
  function dragSource(field: DragField, label: string, content: ReactNode, start: (event: ReactDragEvent<HTMLSpanElement>) => void) {
    const dragging = field === "password" ? draggingPassword : draggingLoginId;
    const phase = press?.field === field ? press.phase : null;
    return <span className={`drag-source${phase ? ` drag-source--${phase}` : ""}${dragging ? " drag-source--dragging" : ""}`}
      draggable={!busy && !draggingPassword} aria-description={t.editor.drag(label)} data-tooltip={dragging || phase ? undefined : t.editor.dragTip} data-tooltip-side="right"
      onPointerDown={(event) => { if (event.button === 0 && !busy && !isGenerating && !draggingPassword) startHold(field, event.clientX, event.clientY); }}
      onDragStart={(event) => {
        // Only a hold of this value of this entry counts; one left from before a change of entry does not.
        const ready = hold.current?.field === field && hold.current.entryId === entry?.id && hold.current.ready && !busy && !isGenerating;
        endHold();
        if (ready) start(event);
        else { event.preventDefault(); onDragTooSoon?.(); }
      }}
      onDragEnd={() => { if (field === "loginId") setDraggingLoginId(false); }}>{content}</span>;
  }
  function startLoginIdDrag(event: ReactDragEvent<HTMLSpanElement>, value: string, label: string) {
    event.dataTransfer.effectAllowed = "copy";
    event.dataTransfer.clearData();
    event.dataTransfer.setData("text/plain", value);
    // The drag image names the field rather than showing the value.
    const image = document.createElement("span");
    image.className = "drag-image";
    image.textContent = label;
    document.body.append(image);
    event.dataTransfer.setDragImage(image, 12, 12);
    window.setTimeout(() => image.remove(), 0);
    setDraggingLoginId(true);
  }
  /**
   * Starts the desktop's own drag in place of the page's: the password never enters the page's drag
   * data, stays masked, and a lock can call the drag off.
   */
  function startPasswordDrag(event: ReactDragEvent<HTMLSpanElement>) {
    event.preventDefault();
    if (!onDragPassword) return;
    setVisibility(hiddenSecrets()); setDraggingPassword(true);
    void onDragPassword().finally(() => { if (alive.current) setDraggingPassword(false); });
  }
  function dragStatus(dragging: boolean) {
    return <span className="drag-status" role="status">{dragging ? t.editor.dragging : ""}</span>;
  }
  function viewField(label: string, value: string, copyable = false, plain = false, draggable = false) {
    if (!value) return null;
    return <div className="entry-view-field"><dt>{label}</dt>
      <dd className={[plain && "entry-view-plain", draggable && "drag-value"].filter(Boolean).join(" ") || undefined}>
        {draggable ? <>{dragSource("loginId", label, value, (event) => startLoginIdDrag(event, value, label))}{dragStatus(draggingLoginId)}</> : value}</dd>
      <span className="field-actions">{copyable && copyButton(value, label)}</span></div>;
  }
  /** The URL with its own open button beside the copy button, so opening never copies and copying never opens. */
  function urlField(value: string) {
    if (!value) return null;
    return <div className="entry-view-field"><dt>URL</dt><dd>{value}</dd>
      <span className="field-actions">
        {onOpenUrl && <button className="icon-btn open-url-btn" type="button" disabled={busy} aria-label={t.common.openUrl}
          data-tooltip={t.editor.openUrlTip} onClick={onOpenUrl}><ExternalLinkIcon /></button>}
        {copyButton(value, "URL")}
      </span></div>;
  }
  function secretView(key: SecretField, label: string, value: string, masked = "••••••••••••", draggable = false) {
    if (!value) return null;
    const dragging = draggable && draggingPassword;
    const shown = visibility[key] === "visible" && !dragging;
    const text = <span className={shown ? "" : "summary-value--password"}>{shown ? value : masked}</span>;
    return <div className="entry-view-field"><dt>{label}</dt>
      <dd className="secret-value">{draggable ? <>{dragSource("password", label, text, startPasswordDrag)}{dragStatus(dragging)}</> : text}</dd>
      <span className="field-actions">{secretToggle(key, label, dragging)}{copyButton(value, label)}</span></div>;
  }

  return <form className={`entry-editor entry-editor--${draft.type} ${editing ? "entry-editor--editing" : ""} ${compact ? "entry-editor--compact" : ""}`} onSubmit={submit}
    onKeyDown={(event) => {
      if (event.key === "Escape" && Object.values(visibility).some((value) => value !== "hidden")) {
        event.stopPropagation(); setVisibility(hiddenSecrets());
      }
    }}>
    <div className="editor-scroll">
      {editing && !entry && <div className="type-tabs-row">
        <div className="segmented type-tabs" role="tablist" aria-label={t.editor.typeTabs}>
          {TYPES.map((type) => <button key={type} type="button" role="tab" data-type={type} aria-selected={draft.type === type}
            disabled={busy || isGenerating} onClick={() => void changeType(type)}>{t.types.chip[type]}</button>)}
        </div>
      </div>}
      {editing ? <div className="editor-fields">
        {field("serviceName", draft.type === "login" ? t.labels.service : t.labels.name, true)}
        {draft.type === "login" ? <>
          {field("loginId", t.labels.loginId, true)}
          {secretInput("password", t.labels.password, true)}
          {field("url", "URL", false, "text", "https://")}
        </> : draft.type === "apiKey" ? <>
          {secretInput("apiKey", t.labels.key, true)}
          {field("keyId", t.labels.keyId)}
          {field("expiresOn", t.labels.expiry, false, "date")}
          {field("url", "URL", false, "text", "https://")}
        </> : draft.type === "financial" ? <>
          {field("loginId", t.labels.loginId, true, "text", t.editor.contractPlaceholder)}
          {secretInput("password", t.labels.loginPassword, true)}
          {secretInput("tradingPassword", t.labels.tradingPassword)}
          {draft.extraSecrets.map(extraSecretInput)}
          {draft.extraSecrets.length < MAX_EXTRA_SECRETS && <div className="editor-more">
            <button className="text-btn" type="button" disabled={busy || isGenerating}
              onClick={() => changeExtraSecrets((secrets) => [...secrets, { label: "", value: "" }])}>{t.editor.addExtraSecret}</button>
          </div>}
          {field("url", "URL", false, "text", "https://")}
        </> : <>
          {secretInput("cardNumber", t.labels.cardNumber, true)}
          {field("cardholder", t.labels.cardholder)}
          {field("expiryMonth", t.labels.expiry, false, "month")}
          {secretInput("securityCode", t.labels.securityCode)}
          {field("url", "URL", false, "text", "https://")}
        </>}
        {showExtras ? <div className="editor-meta" role="group" aria-label={t.editor.meta}>
          {field("group", t.labels.group, false, "text", t.editor.groupPlaceholder)}
          {field("tags", t.labels.tags, false, "text", t.editor.tagsPlaceholder)}
          <div className="editor-field editor-notes"><label className="form-label" htmlFor={`${fieldId}-notes`}>{t.labels.notes}</label>
            <textarea id={`${fieldId}-notes`} className="form-textarea" rows={3} disabled={busy} value={draft.notes} onChange={(event) => change("notes", event.target.value)} />
          </div>
        </div> : <div className="editor-more">
          <button className="text-btn" type="button" disabled={busy} onClick={() => setShowExtras(true)}>{t.editor.addMeta}</button>
        </div>}
      </div> : entry && <><dl className="entry-view-fields">
        {entry.type === "apiKey" ? <>
          {secretView("apiKey", t.labels.key, entry.apiKey.key)}
          {viewField(t.labels.keyId, entry.apiKey.keyId, true)}
          {viewField(t.labels.expiry, entry.apiKey.expiresOn ?? "")}
        </> : entry.type === "creditCard" ? <>
          {secretView("cardNumber", t.labels.cardNumber, entry.card.number, `•••• •••• •••• ${entry.card.number.replace(/\D/g, "").slice(-4)}`)}
          {viewField(t.labels.cardholder, entry.card.cardholder)}
          {viewField(t.labels.expiry, entry.card.expiryMonth ?? "")}
          {secretView("securityCode", t.labels.securityCode, entry.card.securityCode, "•••")}
        </> : entry.type === "financial" ? <>
          {viewField(t.labels.loginId, entry.financial.loginId, true)}
          {secretView("password", t.labels.loginPassword, entry.financial.loginPassword)}
          {secretView("tradingPassword", t.labels.tradingPassword, entry.financial.tradingPassword)}
          {entry.financial.extraSecrets.map((secret, index) => <Fragment key={index}>{secretView(`extra-${index}`, secret.label, secret.value)}</Fragment>)}
        </> : <>
          {viewField(t.labels.loginId, entry.loginId, true, false, true)}
          {secretView("password", t.labels.password, entry.password, undefined, Boolean(onDragPassword))}
        </>}
        {urlField(entry.url)}
      </dl>
      {/* Group, tags and notes organize the entry; they sit apart from the values used to sign in, and quieter. */}
      {!compact && (entry.group || entry.tags.length > 0 || entry.notes) && <dl className="entry-view-fields entry-view-meta" aria-label={t.editor.meta}>
        {viewField(t.labels.group, entry.group ?? "", false, true)}
        {entry.tags.length > 0 && <div className="entry-view-field"><dt>{t.labels.tags}</dt><dd className="entry-view-tags">{entry.tags.map((tag, index) => <span key={`${tag}-${index}`} className="tag-chip">{tag}</span>)}</dd><span /></div>}
        {entry.notes && <div className="entry-view-field entry-view-notes"><dt>{t.labels.notes}</dt><dd>{entry.notes}</dd><span /></div>}
      </dl>}</>}
    </div>
    {editing && <div className="editor-actions">
      {entry && onDelete && <button className="text-btn text-btn--danger entry-delete" type="button" disabled={busy || isGenerating} onClick={onDelete}><TrashIcon />{t.common.delete}</button>}
      <span className="editor-actions-spacer" />
      <button className="btn" type="button" disabled={busy || isGenerating} onClick={onCancel}>{t.common.cancel}</button>
      <button className="btn btn--primary editor-save-btn" type="submit" disabled={busy || isGenerating}>{isSaving ? t.common.saving : t.common.save}</button>
    </div>}
  </form>;
}
