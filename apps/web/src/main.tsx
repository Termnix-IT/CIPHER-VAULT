import React from "react";
import ReactDOM from "react-dom/client";
import { App } from "./App";
import { applyDesignMode, readDesignMode } from "./lib/design-mode";
import { setLanguage } from "./lib/i18n";
import { installValidationTexts } from "./lib/i18n/validation";
import "./styles.css";

// Applied before the first render so the saved design never flashes the default one.
applyDesignMode(readDesignMode());

// Likewise the language, which the desktop app passes in before the page loads (apps/desktop/src/main.rs).
setLanguage(window.passwordManager?.initialLanguage ?? "ja");
installValidationTexts();

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
