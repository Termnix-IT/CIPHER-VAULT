import { useEffect, useRef, useState, type ReactNode } from "react";
import type { LanguageSetting, VaultEntry, VaultMaintenanceOperation } from "@password-manager/shared/types";
import type { DesignMode } from "../lib/design-mode";
import { windowControls } from "../lib/api";
import { loginIdOf, primarySecretOf } from "../lib/entry-list";
import { LANGUAGE_NAMES, t } from "../lib/i18n";
import { DisplayIcon, EntriesIcon, HelpIcon, LockIcon, MaximizeIcon, MinimizeIcon, RestoreIcon, SidebarIcon, WindowCloseIcon, WrenchIcon } from "./Icons";
import { AppInfo } from "./AppInfo";
import { VaultTools } from "./VaultTools";

// The title bar shows icons only; each says its name in a tooltip and to screen readers.
// The former File and Edit menus are one entries menu, Lock and Help are single buttons, and the
// list pane's toggle sits first, so every former menu item still has a way in.
type MenuName = "entries" | "view" | "tools";
/** danger marks an item that removes data: it takes the danger color under the pointer, as the entry menu's delete does. */
type MenuItem = { label: string; shortcut?: string; disabled?: boolean; selected?: boolean; danger?: boolean; action: () => void | Promise<void> } | "separator";
type AppMenuProps = {
  isUnlocked: boolean;
  isBusy: boolean;
  isLoading: boolean;
  hasUnsavedChanges: boolean;
  entryCount: number;
  selectedEntry: VaultEntry | null;
  selectedFavorite: boolean;
  isFormOpen: boolean;
  isEditingEntry: boolean;
  isGroupedView: boolean;
  isSidebarCollapsed: boolean;
  onSidebarCollapsedChange: (collapsed: boolean) => void;
  designMode: DesignMode;
  onDesignModeChange: (mode: DesignMode) => void;
  onRefresh: () => Promise<void>;
  onLock: () => Promise<void>;
  onNewEntry: () => void;
  onEditEntry: () => void;
  onGroupedViewChange: (grouped: boolean) => void;
  onSelectEntry: (id: string) => Promise<void>;
  onCopyLoginId: () => void;
  onCopySecret: () => void;
  onOpenUrl: () => void;
  onToggleFavorite: () => void;
  isCompact: boolean;
  onCompactChange: (compact: boolean) => void;
  isAlwaysOnTop: boolean;
  onAlwaysOnTopChange: (onTop: boolean) => void;
  /** null until the desktop has answered. */
  languageSetting: LanguageSetting | null;
  onLanguageChange: (setting: LanguageSetting) => void;
  onOpenSettings: () => void;
  onMaintenance: (operation: VaultMaintenanceOperation) => void;
  /** Whether the close button puts the window in the tray instead of quitting. */
  closeToTray: boolean;
  onQuit: () => Promise<void>;
};

export function AppMenu(props: AppMenuProps) {
  const selected = props.selectedEntry;
  const secret = selected ? primarySecretOf(selected) : null;
  const [opened, setOpened] = useState<MenuName | null>(null);
  const barRef = useRef<HTMLDivElement>(null);
  const triggerRefs = useRef<Partial<Record<MenuName, HTMLButtonElement | null>>>({});
  const helpRef = useRef<HTMLButtonElement>(null);
  const disabled = !props.isUnlocked || props.isBusy;
  const [isMaximized, setIsMaximized] = useState(false);

  // The maximize button shows "restore" while the window is maximized; any resize may change that.
  // A drag resize fires many events, so the window is asked once it settles.
  useEffect(() => {
    let active = true, timer: ReturnType<typeof setTimeout> | undefined;
    const read = () => { windowControls.isMaximized().then((value) => { if (active) setIsMaximized(value); }, () => undefined); };
    const settled = () => { clearTimeout(timer); timer = setTimeout(read, 150); };
    read();
    window.addEventListener("resize", settled);
    return () => { active = false; clearTimeout(timer); window.removeEventListener("resize", settled); };
  }, []);
  const toolsDisabled = disabled || props.hasUnsavedChanges || props.isLoading;
  // The same rules as the shortcuts: an entry that is open, not being edited.
  const selectedDisabled = disabled || props.isLoading || props.isFormOpen || props.isEditingEntry;
  const sidebarLabel = props.isSidebarCollapsed ? t.menu.expandList : t.menu.collapseList;
  const closeLabel = props.closeToTray ? t.menu.toTray : t.common.close;

  useEffect(() => {
    if (!opened) return;
    const closeOutside = (event: PointerEvent) => {
      if (event.target instanceof Node && !barRef.current?.contains(event.target)) setOpened(null);
    };
    const closeEscape = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      setOpened(null);
      triggerRefs.current[opened]?.focus();
    };
    document.addEventListener("pointerdown", closeOutside);
    document.addEventListener("keydown", closeEscape);
    return () => {
      document.removeEventListener("pointerdown", closeOutside);
      document.removeEventListener("keydown", closeEscape);
    };
  }, [opened]);

  useEffect(() => { setOpened(null); }, [props.isUnlocked]);

  function run(action: () => void | Promise<void>) {
    if (opened) triggerRefs.current[opened]?.focus();
    setOpened(null);
    // Operation errors are displayed by App or the dialog that owns the action.
    void Promise.resolve().then(action).catch(() => undefined);
  }

  function group(name: MenuName, label: string, icon: ReactNode, items: MenuItem[]) {
    return <div className="app-menu-group" key={name}>
      <button type="button" className="app-menu-trigger" ref={(node) => { triggerRefs.current[name] = node; }}
        aria-label={label} data-tooltip={label} aria-haspopup="menu" aria-expanded={opened === name} aria-controls={`app-menu-${name}`}
        onClick={() => setOpened((current) => current === name ? null : name)}>{icon}</button>
      {opened === name && <div className="app-menu-popup" id={`app-menu-${name}`}>
        {items.map((item, index) => item === "separator" ? <hr className="app-menu-separator" key={`separator-${index}`} /> :
          <button type="button" className={`app-menu-item${item.danger ? " app-menu-item--danger" : ""}`} key={item.label}
            disabled={item.disabled} aria-pressed={item.selected} onClick={() => run(item.action)}>
            {item.selected !== undefined && <span className="app-menu-check" aria-hidden="true">{item.selected ? "✓" : ""}</span>}{item.label}
            {item.shortcut && <kbd className="app-menu-shortcut" aria-label={t.menu.shortcut(item.shortcut)}>{item.shortcut}</kbd>}
          </button>)}
      </div>}
    </div>;
  }

  return <AppInfo hasUnsavedChanges={props.hasUnsavedChanges} isSaving={props.isBusy}
    onClose={() => helpRef.current?.focus()} renderTrigger={(openInfo) => (
    <VaultTools key={props.isUnlocked ? "unlocked" : "locked"} entryCount={props.entryCount} disabled={toolsDisabled} onRefresh={props.onRefresh}
      onSelect={props.onSelectEntry} onClose={() => triggerRefs.current.tools?.focus()} renderTrigger={(openTool) => (
        // The empty parts of the bar move the window, and a double click maximizes it (data-tauri-drag-region).
        <div className="app-titlebar" role="banner" data-tauri-drag-region>
          <div className="app-menu-bar" aria-label={t.menu.bar} ref={barRef} onBlur={(event) => {
            if (!event.currentTarget.contains(event.relatedTarget)) setOpened(null);
          }}>
            {props.isUnlocked && <>
              {!props.isCompact && <>
                <button type="button" className="app-menu-trigger" aria-label={sidebarLabel} data-tooltip={sidebarLabel}
                  onClick={() => { setOpened(null); props.onSidebarCollapsedChange(!props.isSidebarCollapsed); }}><SidebarIcon collapsed={props.isSidebarCollapsed} /></button>
                <span className="app-menu-divider" aria-hidden="true" />
              </>}
              {group("entries", t.menu.items, <EntriesIcon />, [
                { label: t.common.newItem, shortcut: "Ctrl+N", disabled: disabled || props.isFormOpen || props.isLoading, action: props.onNewEntry },
                { label: t.menu.editSelected, disabled: disabled || props.isLoading || props.isFormOpen || props.isEditingEntry || !props.selectedEntry, action: props.onEditEntry },
                "separator",
                { label: t.common.copy(t.labels.loginId), shortcut: "Ctrl+B", disabled: selectedDisabled || !selected || !loginIdOf(selected), action: props.onCopyLoginId },
                { label: t.common.copy(secret?.label ?? t.labels.password), shortcut: "Ctrl+Shift+C", disabled: selectedDisabled || !secret?.value, action: props.onCopySecret },
                { label: t.common.openUrl, shortcut: "Ctrl+U", disabled: selectedDisabled || !selected?.url?.trim(), action: props.onOpenUrl },
                { label: props.selectedFavorite ? t.common.removeFavorite : t.common.addFavorite, disabled: disabled || props.isLoading || !selected, action: props.onToggleFavorite },
                "separator",
                { label: t.menu.refresh, disabled: disabled || props.isLoading, action: props.onRefresh }
              ])}
            </>}
            {group("view", t.menu.view, <DisplayIcon />, [
              ...(props.isUnlocked && !props.isCompact ? [
                { label: t.menu.all, disabled, selected: !props.isGroupedView, action: () => props.onGroupedViewChange(false) },
                { label: t.menu.grouped, disabled, selected: props.isGroupedView, action: () => props.onGroupedViewChange(true) },
                "separator" as const,
                { label: t.menu.iconsOnly, selected: props.isSidebarCollapsed, action: () => props.onSidebarCollapsedChange(!props.isSidebarCollapsed) },
                "separator" as const
              ] : []),
              // The window's layout is not vault data either, so it can change while locked.
              { label: t.menu.compact, shortcut: "Ctrl+Shift+M", selected: props.isCompact, action: () => props.onCompactChange(!props.isCompact) },
              { label: t.menu.onTop, selected: props.isAlwaysOnTop, action: () => props.onAlwaysOnTopChange(!props.isAlwaysOnTop) },
              "separator",
              // The design is not vault data, so it stays available on the lock screen.
              { label: t.menu.simple, selected: props.designMode === "simple", action: () => props.onDesignModeChange("simple") },
              { label: t.menu.luminous, selected: props.designMode === "luminous", action: () => props.onDesignModeChange("luminous") },
              // Nor is the language: whoever cannot read the lock screen can change it there.
              ...(props.languageSetting === null ? [] : ["separator" as const,
                { label: t.settings.languageMenuAuto, selected: props.languageSetting === "auto", action: () => props.onLanguageChange("auto") },
                { label: LANGUAGE_NAMES.ja, selected: props.languageSetting === "ja", action: () => props.onLanguageChange("ja") },
                { label: LANGUAGE_NAMES.en, selected: props.languageSetting === "en", action: () => props.onLanguageChange("en") }])
            ])}
            {props.isUnlocked && group("tools", t.menu.tools, <WrenchIcon />, [
              { label: t.menu.settings, disabled: toolsDisabled, action: props.onOpenSettings },
              "separator",
              { label: t.menu.audit, disabled: toolsDisabled, action: () => openTool("audit") },
              { label: t.menu.backup, disabled: toolsDisabled, action: () => openTool("backup") },
              "separator",
              { label: t.menu.rekey, disabled: toolsDisabled, action: () => props.onMaintenance("rekey") },
              { label: t.menu.reset, disabled: toolsDisabled, danger: true, action: () => props.onMaintenance("reset") },
              "separator",
              // Quitting also works while the tray keeps the app; it waits only for a save in progress.
              { label: t.menu.quit, disabled: props.isBusy, action: props.onQuit }
            ])}
            <button type="button" className="app-menu-trigger" ref={helpRef} aria-label={t.menu.info} data-tooltip={t.menu.info}
              onClick={() => { setOpened(null); openInfo(); }}><HelpIcon /></button>
            {props.isUnlocked && <>
              <span className="app-menu-divider app-menu-divider--lock" aria-hidden="true" />
              {/* Set apart and named on its face, so it is not pressed for the button beside it. The compact bar is too narrow for the name. */}
              <button type="button" className="app-menu-trigger app-menu-lock" aria-label={t.menu.lock} data-tooltip={t.menu.lockWithKey} disabled={disabled || props.isLoading}
                onClick={() => { setOpened(null); void Promise.resolve().then(props.onLock).catch(() => undefined); }}><LockIcon />{!props.isCompact && <span aria-hidden="true">{t.menu.lock}</span>}</button>
            </>}
          </div>
          <div className="app-titlebar-spacer" aria-hidden="true" data-tauri-drag-region />
          <div className="window-controls" aria-label={t.menu.window}>
            <button type="button" className="window-control" aria-label={t.menu.minimize} data-tooltip={t.menu.minimize}
              onClick={() => { void windowControls.minimize().catch(() => undefined); }}><MinimizeIcon /></button>
            {!props.isCompact && <button type="button" className="window-control" aria-label={isMaximized ? t.menu.restore : t.menu.maximize} data-tooltip={isMaximized ? t.menu.restore : t.menu.maximize}
              onClick={() => { void windowControls.toggleMaximize().catch(() => undefined); }}>{isMaximized ? <RestoreIcon /> : <MaximizeIcon />}</button>}
            <button type="button" className="window-control window-control--close" aria-label={closeLabel} data-tooltip={closeLabel}
              onClick={() => { void windowControls.close().catch(() => undefined); }}><WindowCloseIcon /></button>
          </div>
        </div>
      )} />
  )} />;
}
