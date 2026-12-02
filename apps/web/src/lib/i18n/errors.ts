import type { Messages } from "./ja";

export type ErrorParams = Record<string, string | number>;
export type ErrorText = string | ((params: ErrorParams) => string);
export type ErrorCode = keyof Messages["errors"];

/**
 * An error that says what happened by a code, as the desktop's errors do (apps/desktop/src/desktop-api.js).
 * The text is chosen when it is shown, so it follows the display language.
 */
export class AppError extends Error {
  constructor(readonly code: ErrorCode, readonly params: ErrorParams = {}) { super(code); }
}

/** The text of an error, or the fallback for one without a known code. */
export function errorTextIn(messages: Messages, error: unknown, fallback: string): string {
  const { code, params } = (error ?? {}) as { code?: unknown; params?: unknown };
  if (typeof code !== "string" || !Object.hasOwn(messages.errors, code)) return fallback;
  const text: ErrorText = messages.errors[code as ErrorCode];
  if (typeof text === "string") return text;
  const given: ErrorParams = typeof params === "object" && params !== null ? { ...params as ErrorParams } : {};
  // The core names an input by its code; the screen calls it by its label.
  if (typeof given.field === "string" && Object.hasOwn(messages.fields, given.field)) given.field = messages.fields[given.field as keyof Messages["fields"]];
  return text(given);
}
