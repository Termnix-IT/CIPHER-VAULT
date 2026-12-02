// The screen's texts in the display language. `t` is the current catalog, so a component reads it while
// rendering and never keeps a text from it: after a change of language, App renders everything again.
// A text kept in state (a notice, an error) is kept as a function that reads `t` when it is shown.
import { useSyncExternalStore } from "react";
import { en } from "./en";
import { ja, type Messages } from "./ja";
import { errorTextIn } from "./errors";

export { AppError, type ErrorCode } from "./errors";

export type Language = "ja" | "en";
/** A text that follows the display language for as long as it is shown. */
export type LiveText = () => string;

export const CATALOGS: Record<Language, Messages> = { ja, en };
/** Each language in its own words, so it can be found whatever the screen is in. */
export const LANGUAGE_NAMES: Record<Language, string> = { ja: "日本語", en: "English" };
const LOCALES: Record<Language, string> = { ja: "ja-JP", en: "en-US" };

let language: Language = "ja";
export let t: Messages = ja;
const listeners = new Set<() => void>();

export function currentLanguage(): Language { return language; }

export function setLanguage(next: Language) {
  if (typeof document !== "undefined") document.documentElement.lang = next;
  if (next === language) return;
  language = next;
  t = CATALOGS[next];
  for (const listener of [...listeners]) listener();
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

/** Renders the component again after each change of language, and with it everything below. */
export function useLanguage(): Language { return useSyncExternalStore(subscribe, currentLanguage); }

export function errorText(error: unknown, fallback: string): string { return errorTextIn(t, error, fallback); }

/** The month is spelled out in English, where "1/2" means a different day to different readers. */
export function formatDate(iso: string): string {
  return new Date(iso).toLocaleDateString(LOCALES[language], language === "ja" ? undefined : { dateStyle: "medium" });
}
export function formatDayTime(iso: string): string {
  return new Date(iso).toLocaleString(LOCALES[language], { month: language === "ja" ? "numeric" : "short", day: "numeric", hour: language === "ja" ? "2-digit" : "numeric", minute: "2-digit" });
}
