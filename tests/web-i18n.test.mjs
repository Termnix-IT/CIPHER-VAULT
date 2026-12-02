import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AppError, errorTextIn } from "../apps/web/src/lib/i18n/errors.ts";
import { CATALOGS, currentLanguage, errorText, setLanguage, t } from "../apps/web/src/lib/i18n/index.ts";

const root = fileURLToPath(new URL("..", import.meta.url));
const codes = JSON.parse(readFileSync(path.join(root, "packages/shared/src/error-codes.json"), "utf8"));
const JAPANESE = /[぀-ヿ一-鿿]/;

/** Every text of a catalog by its path. For a text with parts, its code is searched instead. */
function texts(value, at = "") {
  if (typeof value === "string") return [[at, value]];
  if (typeof value === "function") return [[at, String(value)]];
  return Object.entries(value).flatMap(([key, item]) => texts(item, at ? `${at}.${key}` : key));
}

test("both languages have the same texts, and none is empty", () => {
  const ja = new Map(texts(CATALOGS.ja)), en = new Map(texts(CATALOGS.en));
  assert.deepEqual([...en.keys()].sort(), [...ja.keys()].sort());
  // Japanese puts no space between sentences, and need not say that the release notes are Japanese.
  const mayBeEmpty = new Set(["common.sentenceGap", "update.notesLanguage"]);
  for (const [catalog, name] of [[ja, "ja"], [en, "en"]]) {
    for (const [key, text] of catalog) assert.ok(text !== "" || mayBeEmpty.has(key), `${name}: ${key}`);
  }
});

test("the English texts hold no Japanese", () => {
  for (const [key, text] of texts(CATALOGS.en)) assert.ok(!JAPANESE.test(text), `${key}: ${text}`);
  // Outside the catalogs, the screen's code writes no Japanese for the user. Comments and search words may.
  const source = path.join(root, "apps/web/src");
  const keywords = new Set([path.join("components", "EntryIconBadge.tsx")]);
  for (const file of readdirSync(source, { recursive: true })) {
    if (!/\.tsx?$/.test(file) || file.startsWith(path.join("lib", "i18n")) || keywords.has(file)) continue;
    const code = readFileSync(path.join(source, file), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|\s)\/\/.*$/gm, "");
    assert.ok(!JAPANESE.test(code), `${file}: ${code.split("\n").find((line) => JAPANESE.test(line))}`);
  }
});

test("every code the app can send has a text in both languages", () => {
  for (const [language, messages] of Object.entries(CATALOGS)) {
    for (const code of new Set([...codes.core, ...codes.desktop])) {
      const text = errorTextIn(messages, { code, params: { field: "password", maxBytes: 65536, seconds: 2, line: 2, label: "label", name: "name" } }, "");
      assert.ok(text, `${language}: ${code}`);
      assert.ok(!text.includes("undefined"), `${language}: ${text}`);
    }
    assert.deepEqual(Object.keys(messages.fields).sort(), [...codes.fields].sort(), language);
  }
});

test("an error is shown in the language of the moment, with its parts", () => {
  const error = { code: "tooManyAttempts", params: { seconds: 2 } };
  assert.equal(errorTextIn(CATALOGS.ja, error, ""), "認証の失敗が続いています。2秒後にもう一度お試しください");
  assert.equal(errorTextIn(CATALOGS.en, error, ""), "Too many failed attempts. Try again in 2 seconds");
  assert.equal(errorTextIn(CATALOGS.en, { code: "tooManyAttempts", params: { seconds: 1 } }, ""), "Too many failed attempts. Try again in 1 second");
  // An input is named by its code on the wire, and by its label on the screen.
  const tooLong = { code: "textTooLong", params: { field: "masterPassword", maxBytes: 1024 } };
  assert.equal(errorTextIn(CATALOGS.ja, tooLong, ""), "マスターパスワードの容量が上限を超えています（1024 byteまで）");
  assert.equal(errorTextIn(CATALOGS.en, tooLong, ""), "Master password: too long (up to 1024 bytes)");
  assert.equal(errorTextIn(CATALOGS.en, new AppError("statusUnavailable"), ""), CATALOGS.en.errors.statusUnavailable);
});

test("an error without a known code shows the fallback, never the error's own words", () => {
  for (const error of [new Error("SQLITE_BUSY: C:\\private\\path"), { code: "toString" }, { code: "noSuchCode" }, { code: 1 }, "text", null, undefined]) {
    assert.equal(errorTextIn(CATALOGS.ja, error, "fallback"), "fallback");
  }
});

test("the texts and the errors follow a change of language", () => {
  assert.equal(currentLanguage(), "ja");
  assert.equal(t.common.save, "保存");
  setLanguage("en");
  assert.equal(t.common.save, "Save");
  assert.equal(errorText({ code: "locked" }, ""), "The vault is locked");
  setLanguage("ja");
  assert.equal(errorText({ code: "locked" }, ""), "保管庫はロックされています");
});
