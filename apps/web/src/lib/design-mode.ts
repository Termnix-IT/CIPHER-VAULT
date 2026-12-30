export type DesignMode = "simple" | "luminous";

const STORAGE_KEY = "cipher-vault.design-mode";

// The lock screen needs this before unlocking, so it lives outside the vault. It holds only the mode name.
export function readDesignMode(): DesignMode {
  try { return localStorage.getItem(STORAGE_KEY) === "luminous" ? "luminous" : "simple"; }
  catch { return "simple"; }
}

export function applyDesignMode(mode: DesignMode) {
  document.documentElement.dataset.design = mode;
}

/** False when it could not be kept: the mode then lasts for this run only. */
export function saveDesignMode(mode: DesignMode) {
  try { localStorage.setItem(STORAGE_KEY, mode); return true; } catch { return false; }
}
