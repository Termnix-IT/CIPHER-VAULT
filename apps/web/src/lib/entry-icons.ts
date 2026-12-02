import type { EntryIcon } from "@password-manager/shared/types";
import { AppError } from "./i18n/errors";
import type { Messages } from "./i18n/ja";

/** Preset colors, muted to sit on the dark panels. The core stores only the name. */
export const ICON_COLORS: { name: keyof Messages["icons"]["colors"]; value: string }[] = [
  { name: "slate", value: "#8b96a3" },
  { name: "white", value: "#d9dde1" },
  { name: "red", value: "#e5757d" },
  { name: "orange", value: "#e8955f" },
  { name: "amber", value: "#dcb15c" },
  { name: "lime", value: "#a3c766" },
  { name: "green", value: "#7fbf8f" },
  { name: "teal", value: "#6bb3ad" },
  { name: "cyan", value: "#63bcd0" },
  { name: "sky", value: "#6aa7e0" },
  { name: "blue", value: "#7a8ff0" },
  { name: "indigo", value: "#9488ee" },
  { name: "violet", value: "#b083e8" },
  { name: "purple", value: "#c77ee0" },
  { name: "pink", value: "#e07fb6" },
  { name: "brown", value: "#b89878" }
];
export const DEFAULT_ICON_COLOR = "teal";

export function iconColor(name: string) {
  return (ICON_COLORS.find((color) => color.name === name) ?? ICON_COLORS.find((color) => color.name === DEFAULT_ICON_COLOR)!).value;
}

/** The first character of the name, as the list has always shown it. */
export function entryInitial(name: string) {
  return [...name.trim()][0]?.toUpperCase() ?? "?";
}

export function sameIcon(a: EntryIcon | null | undefined, b: EntryIcon | null | undefined) {
  return JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
}

const IMAGE_TYPES = ["image/png", "image/jpeg", "image/webp"];
const MAX_SOURCE_BYTES = 5 * 1024 * 1024;
const IMAGE_SIZE = 64;
/** The core refuses a larger image (crates/vault-core/src/icons.rs). */
const MAX_IMAGE_BYTES = 32 * 1024;

/**
 * Reads a local picture and redraws it as a 64 px PNG. Only the pixels are kept: the file's
 * metadata and anything embedded in it never reach the vault, and SVG is not accepted because
 * it can carry scripts and links.
 */
export async function imageToIcon(file: File): Promise<EntryIcon> {
  if (!IMAGE_TYPES.includes(file.type)) throw new AppError("imageTypeUnsupported");
  if (file.size > MAX_SOURCE_BYTES) throw new AppError("imageFileTooLarge");
  let bitmap: ImageBitmap;
  try { bitmap = await createImageBitmap(file); }
  catch { throw new AppError("imageUnreadable"); }
  try {
    const canvas = document.createElement("canvas");
    canvas.width = IMAGE_SIZE; canvas.height = IMAGE_SIZE;
    const context = canvas.getContext("2d");
    if (!context) throw new AppError("imageUnreadable");
    // Fill the square from the middle of the picture, as an app icon would be cropped.
    const side = Math.min(bitmap.width, bitmap.height);
    context.imageSmoothingQuality = "high";
    context.drawImage(bitmap, (bitmap.width - side) / 2, (bitmap.height - side) / 2, side, side, 0, 0, IMAGE_SIZE, IMAGE_SIZE);
    const image = canvas.toDataURL("image/png");
    if (!image.startsWith("data:image/png;base64,") || (image.length - 22) * 0.75 > MAX_IMAGE_BYTES) throw new AppError("imageNotReduced");
    return { kind: "image", image };
  } finally { bitmap.close(); }
}
