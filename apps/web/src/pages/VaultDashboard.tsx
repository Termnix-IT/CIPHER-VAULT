import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type MouseEvent, type PointerEvent } from "react";
import type { EntryIcon, VaultEntry, VaultEntrySummary, VaultEntryType, VaultEntryUpsertPayload } from "@password-manager/shared/types";
import { EntryContextMenu } from "../components/EntryContextMenu";
import { EntryEditor } from "../components/EntryEditor";
import { GroupDialog } from "../components/GroupDialog";
import { EntryIconBadge } from "../components/EntryIconBadge";
import { EntryIconPicker } from "../components/EntryIconPicker";
import { FeedbackToast } from "../components/FeedbackToast";
import type { DragField } from "../lib/api";
import { askConfirm, askDiscard } from "../lib/confirm";
import { SIDEBAR_DEFAULT_WIDTH, clampSidebarWidth, readFavoritesOnly, readListSort, readSidebarWidth, saveFavoritesOnly, saveListSort, saveSidebarWidth } from "../lib/layout-prefs";
import { BackIcon, ChevronIcon, CloseIcon, EntriesIcon, FolderPlusIcon, PencilIcon, PlusIcon, SearchIcon, StarIcon, TrashIcon } from "../components/Icons";
import { formatDate, t, type LiveText } from "../lib/i18n";
import { type SortOrder, entrySubtitle, entryType, entryTypeLabel, matchesSearch, normalizeSearch, sortFor } from "../lib/entry-list";

export type CopyNotice = { id: number; text: LiveText; clearsInMs: number | null; tone: "done" | "info" };

type VaultDashboardProps = {
  hasUnsavedChanges: boolean;
  onDirtyChange: (dirty: boolean) => void;
  isFormOpen: boolean;
  onFormOpenChange: (open: boolean) => void;
  isEditingEntry: boolean;
  onEditingChange: (editing: boolean) => void;
  onEditEntry: () => void;
  isGroupedView: boolean;
  onGroupedViewChange: (grouped: boolean) => void;
  isSidebarCollapsed: boolean;
  onSidebarCollapsedChange: (collapsed: boolean) => void;
  entryIcons: Record<string, EntryIcon>;
  onSetEntryIcon: (id: string, icon: EntryIcon | null) => Promise<void>;
  entries: VaultEntrySummary[];
  isLoading: boolean;
  isCreating: boolean;
  isUpdating: boolean;
  isDeleting: boolean;
  isLoadingDetail: boolean;
  isGeneratingPassword: boolean;
  selectedEntry: VaultEntry | null;
  errorMessage: string;
  /** clearsInMs is how long until the desktop app clears the copied value, or null when nothing clears it. */
  copyNotice: CopyNotice | null;
  onCreateEntry: (payload: VaultEntryUpsertPayload) => Promise<void>;
  onSelectEntry: (id: string) => Promise<void>;
  /** Clears the selection, so the detail shows nothing of the item. Only while it is shown, not edited. */
  onCloseEntry: () => void;
  onUpdateEntry: (id: string, payload: VaultEntryUpsertPayload) => Promise<void>;
  onDeleteEntry: (id: string) => Promise<void>;
  onSetEntriesGroup: (ids: string[], group: string | null) => Promise<void>;
  onGeneratePassword: () => Promise<string>;
  /** entryId names the saved entry the value came from, so the copy counts as using it. */
  onCopyToClipboard: (value: string, label: string, entryId?: string) => Promise<void>;
  onSetEntryFavorite: (id: string, favorite: boolean) => void;
  onOpenUrl: (id: string) => void;
  /** Present while the settings allow dragging a password. */
  onDragField: (id: string, field: DragField) => Promise<void>;
  canDragPassword: boolean;
  onDragTooSoon?: () => void;
  /** Grows each time Ctrl+F asks for the search box. */
  searchFocusRequest: number;
};

const TYPE_FILTERS: VaultEntryType[] = ["login", "apiKey", "creditCard", "financial"];
/** Items without a group are kept apart by this key, which no group can have; the heading is only its label. */
const UNGROUPED = "";
const groupLabel = (key: string) => key === UNGROUPED ? t.common.ungrouped : key;

export function VaultDashboard(props: VaultDashboardProps) {
  const { entries, selectedEntry, isFormOpen, isGroupedView, isSidebarCollapsed: collapsed, entryIcons } = props;
  // The saved width is kept as chosen; a narrower window only shows the list narrower.
  const [sidebarWidth, setSidebarWidth] = useState(readSidebarWidth);
  const [windowWidth, setWindowWidth] = useState(() => window.innerWidth);
  const shownSidebarWidth = clampSidebarWidth(sidebarWidth, windowWidth);
  const [resizing, setResizing] = useState(false);
  const [iconPicker, setIconPicker] = useState<{ id: string; x: number; y: number; opener: HTMLElement | null } | null>(null);
  const dashboardRef = useRef<HTMLDivElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const focusSearch = useRef(false);
  const [searchTerm, setSearchTerm] = useState("");
  const [collapsedGroups, setCollapsedGroups] = useState<Set<string>>(new Set());
  const [typeFilter, setTypeFilter] = useState<VaultEntryType | "all">("all");
  const [sortOrder, setSortOrder] = useState<SortOrder>(readListSort);
  const [favoritesOnly, setFavoritesOnly] = useState(readFavoritesOnly);
  const [savedNotice, setSavedNotice] = useState(false);
  const [entryMenu, setEntryMenu] = useState<{ id: string; x: number; y: number } | null>(null);
  const [groupDialogIds, setGroupDialogIds] = useState<string[] | null>(null);
  const entryMenuRow = useRef<HTMLElement | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const favoritesToggleRef = useRef<HTMLButtonElement>(null);
  const highlightRef = useRef<HTMLDivElement>(null);
  const detailRef = useRef<HTMLElement>(null);
  const previousSelection = useRef<string | null>(null);
  const search = normalizeSearch(searchTerm);
  const presentTypes = useMemo(() => TYPE_FILTERS.filter((type) => entries.some((entry) => entryType(entry) === type)), [entries]);
  // A filter for a type that no longer exists falls back to all items instead of showing an empty list.
  const activeType = presentTypes.length > 1 && presentTypes.includes(typeFilter as VaultEntryType) ? typeFilter : "all";
  const favoriteCount = useMemo(() => entries.filter((entry) => entry.favorite).length, [entries]);
  // What the filters leave is what the search goes through.
  const searchable = useMemo(() => entries.filter((entry) => (activeType === "all" || entryType(entry) === activeType)
    && (!favoritesOnly || entry.favorite)), [entries, activeType, favoritesOnly]);
  const filtered = useMemo(() => searchable.filter((entry) => matchesSearch(entry, search)).sort(sortFor(sortOrder)), [searchable, search, sortOrder]);
  const groups = useMemo(() => {
    const result = new Map<string, VaultEntrySummary[]>();
    for (const entry of filtered) {
      const group = entry.group || UNGROUPED;
      result.set(group, [...(result.get(group) ?? []), entry]);
    }
    return [...result.entries()].sort(([a], [b]) => a === b ? 0 : a === UNGROUPED ? 1 : b === UNGROUPED ? -1 : a.localeCompare(b, "ja"));
  }, [filtered]);
  const groupNames = useMemo(() => [...new Set(entries.map((entry) => entry.group ?? "").filter((group) => group !== UNGROUPED))]
    .sort((a, b) => a.localeCompare(b, "ja")), [entries]);
  const menuEntry = entryMenu && entries.find((entry) => entry.id === entryMenu.id);
  const busy = props.isCreating || props.isUpdating || props.isDeleting || props.isLoadingDetail || props.isGeneratingPassword;
  const closeEntryMenu = useCallback((restoreFocus: boolean) => {
    if (restoreFocus) entryMenuRow.current?.focus();
    setEntryMenu(null);
  }, []);

  useEffect(() => {
    if (!savedNotice) return;
    const timer = window.setTimeout(() => setSavedNotice(false), 1600);
    return () => window.clearTimeout(timer);
  }, [savedNotice]);
  useEffect(() => { if (props.isEditingEntry || isFormOpen) setSavedNotice(false); }, [props.isEditingEntry, isFormOpen]);

  // One shared highlight slides between rows; it jumps without sliding when it was hidden before.
  useLayoutEffect(() => {
    const list = listRef.current;
    const highlight = highlightRef.current;
    if (!list || !highlight) return;
    const active = list.querySelector<HTMLElement>(".entry-row--active");
    if (!active) {
      highlight.hidden = true;
      list.classList.remove("entry-list-content--highlighted");
      return;
    }
    const position = () => {
      const top = active.getBoundingClientRect().top - list.getBoundingClientRect().top;
      highlight.style.transform = `translateY(${top}px)`;
      highlight.style.height = `${active.offsetHeight}px`;
    };
    if (highlight.hidden) {
      highlight.style.transition = "none";
      position();
      highlight.hidden = false;
      void highlight.offsetHeight;
      highlight.style.transition = "";
    } else position();
    list.classList.add("entry-list-content--highlighted");
    const observer = new ResizeObserver(position);
    observer.observe(list);
    observer.observe(active);
    return () => observer.disconnect();
  }, [filtered, selectedEntry?.id, isFormOpen, isGroupedView, collapsedGroups, props.isLoading, collapsed]);

  // A new order or filter keeps the chosen row in view; without one in the list, it starts from the top.
  // Only the list scrolls, so the rest of the window never moves.
  const listOrder = `${sortOrder} ${activeType} ${favoritesOnly} ${search} ${!search && isGroupedView}`;
  const shownOrder = useRef(listOrder);
  useLayoutEffect(() => {
    if (shownOrder.current === listOrder) return;
    shownOrder.current = listOrder;
    const scroller = listRef.current?.parentElement;
    const active = listRef.current?.querySelector<HTMLElement>(".entry-row--active");
    if (!scroller) return;
    if (!active) { scroller.scrollTop = 0; return; }
    const top = active.offsetTop, bottom = top + active.offsetHeight;
    if (top < scroller.scrollTop) scroller.scrollTop = top;
    else if (bottom > scroller.scrollTop + scroller.clientHeight) scroller.scrollTop = bottom - scroller.clientHeight;
  }, [listOrder]);

  useEffect(() => {
    if (!collapsed && focusSearch.current) { focusSearch.current = false; searchRef.current?.focus(); }
  }, [collapsed]);
  // Ctrl+F: the icon rail first widens the list, and the effect above then moves to the search box.
  const handledFocusRequest = useRef(props.searchFocusRequest);
  useEffect(() => {
    // Only a request made while this view is shown; one made before it opened was for the other view.
    if (props.searchFocusRequest === handledFocusRequest.current) return;
    handledFocusRequest.current = props.searchFocusRequest;
    if (collapsed) { focusSearch.current = true; props.onSidebarCollapsedChange(false); return; }
    searchRef.current?.focus(); searchRef.current?.select();
  }, [props.searchFocusRequest]);

  useLayoutEffect(() => {
    if (props.isLoadingDetail) return;
    const selection = isFormOpen ? "new" : selectedEntry?.id ?? null;
    const previous = previousSelection.current;
    previousSelection.current = selection;
    if (!selection || selection === previous) return;
    const form = detailRef.current?.querySelector(".entry-editor");
    const heading = detailRef.current?.querySelector(".inspector-title");
    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
    if (!form || reducedMotion.matches) return;
    const rows = [...(listRef.current?.querySelectorAll<HTMLElement>(".entry-row") ?? [])];
    const nextIndex = rows.findIndex((row) => row.dataset.entryId === selection);
    const oldIndex = rows.findIndex((row) => row.dataset.entryId === previous);
    const offset = oldIndex >= 0 && nextIndex >= 0 && nextIndex < oldIndex ? -4 : 4;
    // Animate only the current DOM. Never retain an outgoing editor or a snapshot of its secrets.
    const frames = [{ opacity: 0, transform: `translateY(${offset}px)` }, { opacity: 1, transform: "translateY(0)" }];
    const timing = { duration: 160, easing: "cubic-bezier(.2,.75,.25,1)" };
    const animations = [form.animate(frames, timing), heading?.animate(frames, timing)];
    const cancel = () => animations.forEach((animation) => animation?.cancel());
    const preferenceChanged = () => { if (reducedMotion.matches) cancel(); };
    reducedMotion.addEventListener("change", preferenceChanged);
    return () => { cancel(); reducedMotion.removeEventListener("change", preferenceChanged); };
  }, [selectedEntry?.id, isFormOpen, props.isLoadingDetail]);

  /** Shows nothing of the open item, without locking; the list keeps its row in focus. */
  function closeDetail() {
    if (!selectedEntry || isFormOpen || props.isEditingEntry || busy || props.isLoadingDetail) return;
    const id = selectedEntry.id;
    setSavedNotice(false); props.onCloseEntry();
    window.setTimeout(() => (listRef.current?.querySelector<HTMLElement>(`[data-entry-id="${CSS.escape(id)}"]`) ?? searchRef.current)?.focus(), 0);
  }

  // The questions are the app's dialogs (lib/confirm.ts), so the answers arrive later; locking
  // answers them with "no", and the dialog keeps the rest of the screen still while it is open.
  async function canDiscard() {
    return !props.hasUnsavedChanges || askDiscard("plain");
  }
  async function openCreate() {
    if (busy || isFormOpen || !await canDiscard()) return;
    props.onDirtyChange(false);
    props.onEditingChange(false);
    props.onFormOpenChange(true);
  }
  async function cancelEditing() {
    if (busy || !await canDiscard()) return;
    props.onDirtyChange(false);
    props.onEditingChange(false);
    props.onFormOpenChange(false);
  }
  /** Asks before an action that would drop unsaved input, and leaves the form only when there was some. */
  async function confirmDiscard() {
    if (!await canDiscard()) return false;
    if (props.hasUnsavedChanges) {
      props.onDirtyChange(false);
      props.onEditingChange(false);
      props.onFormOpenChange(false);
    }
    return true;
  }
  async function deleteTarget(target: Pick<VaultEntrySummary, "id" | "serviceName">) {
    if (busy || !await askConfirm({ title: t.detail.deleteTitle, message: t.detail.deleteMessage(target.serviceName), confirmLabel: t.common.delete })) return;
    // Deleting the item being edited already answers what happens to its edits.
    if (!(props.isEditingEntry && selectedEntry?.id === target.id) && !await confirmDiscard()) return;
    void props.onDeleteEntry(target.id).catch(() => {});
  }
  function deleteSelected() {
    if (selectedEntry) void deleteTarget(selectedEntry);
  }
  async function setGroup(id: string, group: string | null) {
    if (!busy && await confirmDiscard()) void props.onSetEntriesGroup([id], group).catch(() => {});
  }
  async function openGroupDialog(initialIds: string[]) {
    if (!busy && await confirmDiscard()) setGroupDialogIds(initialIds);
  }
  async function submitGroup(ids: string[], group: string) {
    await props.onSetEntriesGroup(ids, group);
    // Show the result: a search would hide the group headings, and the group could be collapsed.
    setSearchTerm("");
    setCollapsedGroups((current) => { const next = new Set(current); next.delete(group); return next; });
    props.onGroupedViewChange(true);
  }
  function openEntryMenu(event: MouseEvent<HTMLButtonElement>, id: string) {
    event.preventDefault();
    if (busy) return;
    // The menu key has no pointer position, so its menu opens under the row.
    const rect = event.currentTarget.getBoundingClientRect(), fromPointer = event.button === 2;
    entryMenuRow.current = event.currentTarget;
    setEntryMenu({ id, x: fromPointer ? event.clientX : rect.left + 16, y: fromPointer ? event.clientY : rect.bottom });
  }
  function changeSortOrder(order: SortOrder) { setSortOrder(order); saveListSort(order); }
  function changeFavoritesOnly(next: boolean) { setFavoritesOnly(next); saveFavoritesOnly(next); }
  function openIconPicker(id: string, opener: HTMLElement | null, x: number, y: number) {
    if (!busy) setIconPicker({ id, x, y, opener });
  }
  const closeIconPicker = useCallback(() => {
    setIconPicker((current) => { current?.opener?.focus(); return null; });
  }, []);

  useEffect(() => {
    const resized = () => setWindowWidth(window.innerWidth);
    window.addEventListener("resize", resized);
    return () => window.removeEventListener("resize", resized);
  }, []);

  // The pane's edge follows the pointer directly; the width is kept once the drag ends.
  function startResize(event: PointerEvent<HTMLDivElement>) {
    if (event.button !== 0) return;
    event.preventDefault();
    const handle = event.currentTarget, start = event.clientX, from = shownSidebarWidth;
    handle.setPointerCapture(event.pointerId);
    setResizing(true);
    let width = from;
    const move = (next: globalThis.PointerEvent) => {
      width = clampSidebarWidth(from + next.clientX - start, window.innerWidth);
      dashboardRef.current?.style.setProperty("--sidebar-width", `${width}px`);
    };
    const end = () => {
      handle.removeEventListener("pointermove", move);
      handle.removeEventListener("pointerup", end);
      handle.removeEventListener("pointercancel", end);
      setResizing(false); setSidebarWidth(width); saveSidebarWidth(width);
    };
    handle.addEventListener("pointermove", move);
    handle.addEventListener("pointerup", end);
    handle.addEventListener("pointercancel", end);
  }
  function resizeByKey(event: KeyboardEvent<HTMLDivElement>) {
    const step = event.shiftKey ? 48 : 16;
    const next = event.key === "ArrowLeft" ? shownSidebarWidth - step : event.key === "ArrowRight" ? shownSidebarWidth + step
      : event.key === "Home" ? 0 : event.key === "End" ? Infinity : event.key === "Enter" ? SIDEBAR_DEFAULT_WIDTH : null;
    if (next === null) return;
    event.preventDefault();
    const width = clampSidebarWidth(next, windowWidth);
    setSidebarWidth(width); saveSidebarWidth(width);
  }

  function renderEntry(entry: VaultEntrySummary) {
    const active = !isFormOpen && selectedEntry?.id === entry.id;
    return <button key={entry.id} type="button" data-entry-id={entry.id}
      className={`entry-row ${active ? "entry-row--active" : ""} ${entryMenu?.id === entry.id ? "entry-row--menu" : ""}`}
      disabled={busy} aria-current={active ? "true" : undefined}
      aria-label={collapsed ? entry.serviceName : undefined} data-tooltip={collapsed ? entry.serviceName : undefined} data-tooltip-side="right"
      onContextMenu={(event) => openEntryMenu(event, entry.id)}
      onClick={() => {
        if (active) return;
        void canDiscard().then((discard) => { if (discard) { setSavedNotice(false); void props.onSelectEntry(entry.id); } });
      }}>
      <EntryIconBadge name={entry.serviceName} icon={entryIcons[entry.id]} />
      {!collapsed && <span className="entry-info">
        <span className="entry-name">{entry.serviceName}</span>
        <span className="entry-login">{entrySubtitle(entry)}</span>
      </span>}
      {!collapsed && entry.favorite && <span className="entry-favorite" role="img" aria-label={t.common.favorite}><StarIcon filled /></span>}
    </button>;
  }
  function favoriteButton(id: string, favorite: boolean) {
    const label = favorite ? t.common.removeFavorite : t.common.addFavorite;
    return <button className={`icon-btn favorites-toggle ${favorite ? "favorites-toggle--on" : ""}`} type="button" aria-pressed={favorite}
      aria-label={label} data-tooltip={label} onClick={() => props.onSetEntryFavorite(id, !favorite)}><StarIcon filled={favorite} /></button>;
  }
  const showHeader = isFormOpen || Boolean(selectedEntry) || props.isLoadingDetail;
  function focusSearchBox() {
    if (collapsed) { focusSearch.current = true; props.onSidebarCollapsedChange(false); return; }
    searchRef.current?.focus();
  }

  const pickerEntry = iconPicker && entries.find((entry) => entry.id === iconPicker.id);
  const selectedSummary = selectedEntry && entries.find((entry) => entry.id === selectedEntry.id);
  const favoritesLabel = favoritesOnly ? t.common.showAll : t.common.showFavorites;
  const searchLabel = search ? t.list.searchActive(searchTerm.trim()) : t.common.search;

  return <div className={`cipher-dashboard ${collapsed ? "cipher-dashboard--collapsed" : ""} ${resizing ? "cipher-dashboard--resizing" : ""}`} ref={dashboardRef}
    style={{ ["--sidebar-width" as string]: `${shownSidebarWidth}px` }} aria-busy={busy || props.isLoading}
    // Escape closes the shown item. A shown password takes the first Escape (EntryEditor), a dialog or menu
    // takes its own, and a typed field keeps it.
    onKeyDown={(event) => {
      if (event.key !== "Escape" || event.defaultPrevented || event.ctrlKey || event.altKey || event.shiftKey || event.metaKey) return;
      if ((event.target as HTMLElement).closest("input, textarea, select, [contenteditable='true']")) return;
      if (!selectedEntry || isFormOpen || props.isEditingEntry) return;
      event.preventDefault(); closeDetail();
    }}>
    <aside className="vault-sidebar" aria-label={t.list.label}>
      {collapsed ? <div className="sidebar-controls sidebar-rail">
        <button className={`icon-btn ${search ? "sidebar-rail-search--active" : ""}`} type="button"
          aria-label={searchLabel} data-tooltip={searchLabel} data-tooltip-side="right"
          onClick={() => { focusSearch.current = true; props.onSidebarCollapsedChange(false); }}><SearchIcon /></button>
        <button className="icon-btn" type="button" aria-label={t.common.newItem} data-tooltip={t.common.newItem} data-tooltip-side="right" disabled={busy || isFormOpen} onClick={openCreate}><PlusIcon /></button>
        <button className={`icon-btn favorites-toggle ${favoritesOnly ? "favorites-toggle--on" : ""}`} type="button" aria-pressed={favoritesOnly}
          aria-label={favoritesLabel} data-tooltip={favoritesLabel} data-tooltip-side="right" onClick={() => changeFavoritesOnly(!favoritesOnly)}><StarIcon filled={favoritesOnly} /></button>
      </div> : <div className="sidebar-controls">
        <div className="sidebar-head">
          <div className="search-box">
            <SearchIcon />
            <input className="search-input" type="search" aria-label={t.common.search} placeholder={t.common.search} ref={searchRef}
              value={searchTerm} onChange={(event) => setSearchTerm(event.target.value)} />
            {searchTerm && <button className="icon-btn" type="button" aria-label={t.common.clearSearch} onClick={() => setSearchTerm("")}><CloseIcon /></button>}
          </div>
          <button className="btn sidebar-add" type="button" aria-label={t.common.newItem} data-tooltip={t.common.newItem} disabled={busy || isFormOpen} onClick={openCreate}><PlusIcon /></button>
          <button className="btn sidebar-group-add" type="button" aria-label={t.list.newGroup} data-tooltip={t.list.newGroup} disabled={busy || entries.length === 0} onClick={() => openGroupDialog([])}><FolderPlusIcon /></button>
        </div>
        {/* No chip pressed shows every kind; pressing the chosen one again goes back to all of them. */}
        {presentTypes.length > 1 && <div className="list-filter" role="group" aria-label={t.list.byType}>
          {presentTypes.map((type) => <button key={type} type="button" aria-pressed={activeType === type}
            data-tooltip={activeType === type ? t.list.clearFilter : undefined} onClick={() => setTypeFilter(activeType === type ? "all" : type)}>{t.types.chip[type]}</button>)}
        </div>}
        {entries.length > 0 && <div className="list-meta">
          <span className="list-meta-start">
            <button ref={favoritesToggleRef} className={`icon-btn favorites-toggle ${favoritesOnly ? "favorites-toggle--on" : ""}`} type="button" aria-pressed={favoritesOnly}
              aria-label={favoritesLabel} data-tooltip={favoritesLabel} onClick={() => changeFavoritesOnly(!favoritesOnly)}><StarIcon filled={favoritesOnly} /></button>
            {/* While searching, how many of all; here rather than in the search box, which a narrow list leaves no room to type in. */}
            <span className="list-count" role="status">{(favoritesOnly ? t.list.favoriteCount : t.list.count)(filtered.length, search ? searchable.length : null)}</span>
          </span>
          <select className="list-sort" aria-label={t.list.sort} value={sortOrder} onChange={(event) => changeSortOrder(event.target.value as SortOrder)}>
            <option value="name">{t.list.sortName}</option>
            <option value="updated">{t.list.sortUpdated}</option>
            <option value="used">{t.list.sortUsed}</option>
          </select>
        </div>}
      </div>}
      <div className="entry-list">
        <div className="entry-list-content" ref={listRef} data-sort={sortOrder}>
          <div className="entry-highlight" ref={highlightRef} aria-hidden="true" hidden />
          {props.isLoading && <p className="empty-state-text" role="status">{t.common.loading}</p>}
          {!props.isLoading && !collapsed && search && filtered.length === 0 && <div className="list-empty" role="status">
            <p>{t.list.noMatch}</p>
            <button className="btn btn--small" type="button" onClick={() => { setSearchTerm(""); searchRef.current?.focus(); }}>{t.common.clearSearch}</button>
          </div>}
          {!props.isLoading && !search && !collapsed && favoritesOnly && filtered.length === 0 && entries.length > 0 && <div className="list-empty" role="status">
            <p>{favoriteCount ? t.list.noFavoriteOfType : t.list.noFavorite}</p>
            <button className="btn btn--small" type="button" onClick={() => { changeFavoritesOnly(false); favoritesToggleRef.current?.focus(); }}>{t.common.showAll}</button>
          </div>}
          {!props.isLoading && collapsed && (isGroupedView && !search
            ? groups.map(([name, items]) => <div key={name} className="rail-group" role="group" aria-label={groupLabel(name)}>{items.map(renderEntry)}</div>)
            : filtered.map(renderEntry))}
          {!props.isLoading && !collapsed && (isGroupedView && !search ? groups.map(([name, items]) => <div key={name}>
            <button className="group-header" type="button" aria-expanded={!collapsedGroups.has(name)} onClick={() => setCollapsedGroups((current) => {
              const next = new Set(current); if (next.has(name)) next.delete(name); else next.add(name); return next;
            })}>
              <ChevronIcon />
              <span className="group-header-name">{groupLabel(name)}</span><span className="group-header-count">{items.length}</span>
            </button>
            {!collapsedGroups.has(name) && items.map(renderEntry)}
          </div>) : filtered.map(renderEntry))}
        </div>
      </div>
    </aside>
    {!collapsed && <div className="pane-resizer" role="separator" aria-orientation="vertical" aria-label={t.list.width} tabIndex={0}
      aria-valuemin={clampSidebarWidth(0)} aria-valuemax={clampSidebarWidth(Infinity, windowWidth)} aria-valuenow={shownSidebarWidth}
      onPointerDown={startResize} onKeyDown={resizeByKey} onDoubleClick={() => { setSidebarWidth(SIDEBAR_DEFAULT_WIDTH); saveSidebarWidth(SIDEBAR_DEFAULT_WIDTH); }} />}
    <section className="vault-detail" ref={detailRef} aria-label={isFormOpen ? t.common.newItem : props.isEditingEntry ? t.detail.editing : t.detail.label}>
      {showHeader && <div className="inspector-header">
        {/* Closing the detail sits at the far left, apart from 削除 at the far right, and is not an × that could be taken for
            the window's own close just above it. Like the new-item form, editing has none: キャンセル leaves it. */}
        {selectedEntry && !isFormOpen && !props.isEditingEntry && <button className="icon-btn inspector-back" type="button"
          aria-label={t.detail.close} data-tooltip={t.detail.closeWithKey} data-tooltip-side="start" disabled={busy} onClick={closeDetail}><BackIcon /></button>}
        {selectedEntry && !isFormOpen && <button className="inspector-icon" type="button" disabled={busy}
          aria-label={t.detail.editIcon} data-tooltip={t.detail.editIcon} aria-haspopup="dialog" aria-expanded={iconPicker?.id === selectedEntry.id}
          onClick={(event) => { const rect = event.currentTarget.getBoundingClientRect(); openIconPicker(selectedEntry.id, event.currentTarget, rect.left, rect.bottom + 6); }}>
          <EntryIconBadge name={selectedEntry.serviceName} icon={entryIcons[selectedEntry.id]} className="entry-badge--large" />
        </button>}
        <div className="inspector-heading">
          <h1 className="inspector-title">{isFormOpen ? t.common.newItem : selectedEntry?.serviceName ?? ""}</h1>
          {selectedEntry && !isFormOpen && <p className="inspector-meta">
            {entryTypeLabel(selectedEntry.type)} · {t.detail.updated(formatDate(selectedEntry.updatedAt))}
            <span className="inspector-saved" role="status">{savedNotice ? t.detail.saved : ""}</span>
          </p>}
        </div>
        {selectedEntry && !isFormOpen && !props.isEditingEntry && <div className="inspector-actions">
          {favoriteButton(selectedEntry.id, Boolean(selectedSummary?.favorite))}
          <button className="icon-btn" type="button" aria-label={t.common.edit} data-tooltip={t.common.edit} disabled={busy} onClick={props.onEditEntry}><PencilIcon /></button>
          <button className="icon-btn inspector-delete" type="button" aria-label={t.common.delete} data-tooltip={t.common.delete} data-tooltip-side="end" disabled={busy} onClick={deleteSelected}><TrashIcon /></button>
        </div>}
      </div>}
      {props.isLoadingDetail ? <p className="empty-state-text" role="status">{t.common.opening}</p> : isFormOpen || selectedEntry ?
        <EntryEditor key={isFormOpen ? "new" : selectedEntry!.id}
          entry={isFormOpen ? null : selectedEntry} isEditing={isFormOpen || props.isEditingEntry} busy={busy} isSaving={props.isCreating || props.isUpdating}
          isGenerating={props.isGeneratingPassword} onDirtyChange={props.onDirtyChange}
          onGenerate={props.onGeneratePassword}
          onCopy={(value, label) => props.onCopyToClipboard(value, label, !isFormOpen && !props.isEditingEntry ? selectedEntry?.id : undefined)}
          onOpenUrl={!isFormOpen && !props.isEditingEntry && selectedEntry ? () => props.onOpenUrl(selectedEntry.id) : undefined}
          onDragField={!isFormOpen && !props.isEditingEntry && selectedEntry ? (field) => props.onDragField(selectedEntry.id, field) : undefined} canDragPassword={props.canDragPassword}
          onDragTooSoon={props.onDragTooSoon}
          onSave={async (payload) => {
            if (isFormOpen) { await props.onCreateEntry(payload); props.onFormOpenChange(false); }
            else if (selectedEntry) await props.onUpdateEntry(selectedEntry.id, payload);
            setSavedNotice(true);
          }}
          onDelete={isFormOpen ? undefined : deleteSelected}
          onCancel={cancelEditing} /> :
        props.isLoading ? null : entries.length === 0 ? <div className="inspector-empty">
          <span className="inspector-empty-mark" aria-hidden="true"><EntriesIcon /></span>
          <h2>{t.detail.firstTitle}</h2>
          <p>{t.detail.firstNote}</p>
          <div className="inspector-empty-actions">
            <button className="btn btn--primary" type="button" disabled={busy} onClick={openCreate}><PlusIcon />{t.common.newItem}</button>
          </div>
        </div> : <div className="inspector-empty">
          <span className="inspector-empty-mark" aria-hidden="true"><EntriesIcon /></span>
          <h2>{t.detail.chooseTitle}</h2>
          <p>{t.detail.chooseNote}</p>
          <div className="inspector-empty-actions">
            <button className="btn" type="button" onClick={focusSearchBox}><SearchIcon />{t.common.search}<kbd className="kbd-hint">Ctrl+F</kbd></button>
            <button className="btn" type="button" disabled={busy} onClick={openCreate}><PlusIcon />{t.common.newItem}<kbd className="kbd-hint">Ctrl+N</kbd></button>
          </div>
        </div>}
      <FeedbackToast errorMessage={props.errorMessage} copyNotice={props.copyNotice} />
    </section>
    {entryMenu && menuEntry && <EntryContextMenu key={menuEntry.id} entry={menuEntry} x={entryMenu.x} y={entryMenu.y} groupNames={groupNames} onClose={closeEntryMenu}
      onAddToGroup={(group) => setGroup(menuEntry.id, group)} onNewGroup={() => openGroupDialog([menuEntry.id])}
      onRemoveFromGroup={() => setGroup(menuEntry.id, null)} onDelete={() => deleteTarget(menuEntry)}
      onToggleFavorite={() => props.onSetEntryFavorite(menuEntry.id, !menuEntry.favorite)}
      onChangeIcon={() => openIconPicker(menuEntry.id, entryMenuRow.current, entryMenu.x, entryMenu.y)} />}
    {iconPicker && pickerEntry && <EntryIconPicker key={pickerEntry.id} name={pickerEntry.serviceName} icon={entryIcons[pickerEntry.id] ?? null}
      x={iconPicker.x} y={iconPicker.y} onClose={closeIconPicker} onSave={(icon) => props.onSetEntryIcon(pickerEntry.id, icon)} />}
    {groupDialogIds && <GroupDialog entries={entries} groupNames={groupNames} initialIds={groupDialogIds} onSubmit={submitGroup} onClose={() => setGroupDialogIds(null)} />}
  </div>;
}
