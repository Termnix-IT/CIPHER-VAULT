// Ordering, search and the values of each kind of entry, shared by the normal list and the compact view.
import type { VaultEntry, VaultEntrySummary, VaultEntryType } from "@password-manager/shared/types";
import { t } from "./i18n";

export type SortOrder = "name" | "updated" | "used";

export function entryTypeLabel(type?: VaultEntryType) {
  return t.types.label[type ?? "login"];
}
export const entryType = (entry: VaultEntrySummary): VaultEntryType => entry.type ?? "login";
// The order of names is the same in every display language, so changing it never moves the list.
export const byName = (a: VaultEntrySummary, b: VaultEntrySummary) => a.serviceName.localeCompare(b.serviceName, "ja", { numeric: true, sensitivity: "base" });
export const byUpdated = (a: VaultEntrySummary, b: VaultEntrySummary) => b.updatedAt.localeCompare(a.updatedAt) || byName(a, b);
/** Most recently used first; entries never used follow in name order. */
export const byLastUsed = (a: VaultEntrySummary, b: VaultEntrySummary) => (b.lastUsedAt ?? "").localeCompare(a.lastUsedAt ?? "") || byName(a, b);
export const sortFor = (order: SortOrder) => order === "name" ? byName : order === "updated" ? byUpdated : byLastUsed;

/** The search covers the names and labels the list shows, never a secret. */
export function matchesSearch(entry: VaultEntrySummary, search: string) {
  return !search || [entry.serviceName, entry.loginId ?? "", entry.group ?? "", entryTypeLabel(entry.type), ...entry.tags]
    .some((field) => field.toLocaleLowerCase("ja-JP").includes(search));
}
export const normalizeSearch = (text: string) => text.trim().toLocaleLowerCase("ja-JP");

export function entrySubtitle(entry: VaultEntrySummary) {
  return entry.type === "creditCard" ? `•••• ${entry.cardLast4}` : entry.type === "apiKey" || entry.type === "financial" ? entryTypeLabel(entry.type) : entry.loginId;
}

/** The login ID of an entry, for the entries that have one. A bank's is its contract number. */
export function loginIdOf(entry: VaultEntry): string | null {
  return entry.type === "financial" ? entry.financial.loginId : entry.type === "apiKey" || entry.type === "creditCard" ? null : entry.loginId;
}

/** The secret a sign-in needs most: the password, an API key, or a card number. */
export function primarySecretOf(entry: VaultEntry): { value: string; label: string } {
  return entry.type === "apiKey" ? { value: entry.apiKey.key, label: t.labels.key }
    : entry.type === "creditCard" ? { value: entry.card.number, label: t.labels.cardNumber }
    : entry.type === "financial" ? { value: entry.financial.loginPassword, label: t.labels.loginPassword }
    : { value: entry.password, label: t.labels.password };
}
