import { useFieldCheck } from "./FieldInput";

const EXAMPLE = Array.from({ length: 4 }, () => "XXXXX-XXXXX-XXXXX").join("\n");

/**
 * Takes the recovery key as four lines, typed or pasted at once. What the text may look like is decided by
 * the core (crates/vault-core/src/recovery_key.rs), which also names the line that is wrong. Like a password
 * field, it gives nothing back to the clipboard, where this app could not clear it.
 */
export function RecoveryKeyField({ label, value, invalid = false, disabled, onChange }: { label: string; value: string; invalid?: boolean; disabled: boolean; onChange: (value: string) => void }) {
  const { control, message } = useFieldCheck(value, invalid);
  return <label className="vault-tool-field recovery-key-field">{label}
    <textarea data-first name="recovery-key" className="form-textarea" rows={4} maxLength={1024} required disabled={disabled} placeholder={EXAMPLE} {...control}
      onCopy={(event) => event.preventDefault()} onCut={(event) => event.preventDefault()} onDragStart={(event) => event.preventDefault()}
      autoComplete="off" autoCapitalize="characters" spellCheck={false} value={value} onChange={(event) => onChange(event.target.value)} />{message}</label>;
}
