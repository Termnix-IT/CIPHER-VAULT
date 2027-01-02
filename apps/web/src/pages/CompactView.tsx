import { useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import type { EntryIcon, VaultEntry, VaultEntrySummary } from "@password-manager/shared/types";
import { EntryEditor } from "../components/EntryEditor";
import { EntryIconBadge } from "../components/EntryIconBadge";
import { FeedbackToast } from "../components/FeedbackToast";
import { BackIcon, CloseIcon, ExpandIcon, PinIcon, SearchIcon, StarIcon } from "../components/Icons";
import type { DragField } from "../lib/api";
import { byLastUsed, byName, entrySubtitle, entryTypeLabel, matchesSearch, normalizeSearch } from "../lib/entry-list";
import { AppError, currentLanguage, t } from "../lib/i18n";
import type { CopyNotice } from "./VaultDashboard";

/** How many recently used entries the compact list shows above the rest. */
const RECENT_LIMIT = 8;

type CompactViewProps = {
  entries: VaultEntrySummary[];
  entryIcons: Record<string, EntryIcon>;
  selectedEntry: VaultEntry | null;
  isLoading: boolean;
  isLoadingDetail: boolean;
  busy: boolean;
  errorMessage: string;
  copyNotice: CopyNotice | null;
  isAlwaysOnTop: boolean;
  onAlwaysOnTopChange: (onTop: boolean) => void;
  onExitCompact: () => void;
  onSelectEntry: (id: string) => Promise<void>;
  onCopyToClipboard: (value: string, label: string, entryId?: string) => Promise<void>;
  onOpenUrl: (id: string) => void;
  onSetEntryFavorite: (id: string, favorite: boolean) => void;
  /** Present while the settings allow dragging a password. */
  onDragField: (id: string, field: DragField) => Promise<void>;
  canDragPassword: boolean;
  onDragTooSoon?: () => void;
  onDirtyChange: (dirty: boolean) => void;
  /** The entry shown in full, or null for the list. The shortcuts act only on this one. */
  onDetailChange: (id: string | null) => void;
  searchFocusRequest: number;
};

const noGeneration = () => Promise.reject(new AppError("compactCannotGenerate"));
const noSave = async () => undefined;
const noCancel = () => undefined;

/**
 * One narrow column for signing in: find an entry, then copy its ID and secret or open its URL.
 * Notes, tags and groups stay in the normal view, and so does editing. Secrets keep the normal
 * view's rules: two clicks to show, hidden again on any change, and copies that expire.
 */
export function CompactView(props: CompactViewProps) {
  const { entries, entryIcons, selectedEntry } = props;
  const [searchTerm, setSearchTerm] = useState("");
  const [favoritesOnly, setFavoritesOnly] = useState(false);
  // The entry this view shows. It starts on the entry the normal view had open.
  const [detailId, setDetailId] = useState<string | null>(() => selectedEntry?.id ?? null);
  const searchRef = useRef<HTMLInputElement>(null);
  const favoritesRef = useRef<HTMLButtonElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const search = normalizeSearch(searchTerm);

  const language = currentLanguage();
  const groups = useMemo(() => {
    const matching = entries.filter((entry) => (!favoritesOnly || entry.favorite) && matchesSearch(entry, search));
    if (!matching.length) return [];
    if (search) return [{ name: t.compact.results, items: [...matching].sort((a, b) => Number(Boolean(b.favorite)) - Number(Boolean(a.favorite)) || byLastUsed(a, b)) }];
    const favorites = matching.filter((entry) => entry.favorite).sort(byName);
    if (favoritesOnly) return [{ name: t.common.favorite, items: favorites }];
    const recent = matching.filter((entry) => !entry.favorite && entry.lastUsedAt).sort(byLastUsed).slice(0, RECENT_LIMIT);
    const shown = new Set([...favorites, ...recent].map((entry) => entry.id));
    const rest = matching.filter((entry) => !shown.has(entry.id)).sort(byName);
    return [{ name: t.common.favorite, items: favorites }, { name: t.compact.recent, items: recent },
      { name: favorites.length || recent.length ? t.compact.others : t.compact.all, items: rest }].filter((group) => group.items.length > 0);
  }, [entries, search, favoritesOnly, language]);
  const firstMatch = groups[0]?.items[0];
  const detailSummary = detailId ? entries.find((entry) => entry.id === detailId) : undefined;
  const showingDetail = Boolean(detailId && detailSummary);

  useEffect(() => { if (!showingDetail) searchRef.current?.focus(); }, []);
  // A layout effect, so the shortcuts change together with the screen. A plain effect runs in a later
  // task, and a shortcut pressed before it would copy the secret of the entry that had just left.
  useLayoutEffect(() => {
    props.onDetailChange(showingDetail ? detailId : null);
    return () => props.onDetailChange(null);
  }, [showingDetail, detailId]);
  // Only a request made while this view is shown; one made before it opened was for the normal view.
  const handledFocusRequest = useRef(props.searchFocusRequest);
  useEffect(() => {
    if (props.searchFocusRequest === handledFocusRequest.current) return;
    handledFocusRequest.current = props.searchFocusRequest;
    setDetailId(null);
    searchRef.current?.focus(); searchRef.current?.select();
  }, [props.searchFocusRequest]);
  // An entry deleted or locked away elsewhere leaves the list on screen.
  useEffect(() => { if (detailId && !detailSummary && !props.isLoading) setDetailId(null); }, [detailId, detailSummary, props.isLoading]);

  function open(id: string) {
    setDetailId(id);
    if (selectedEntry?.id !== id) void props.onSelectEntry(id);
  }
  function backToList() {
    const id = detailId;
    setDetailId(null);
    // The row the entry came from keeps the place, so the arrow keys go on from there.
    window.setTimeout(() => (listRef.current?.querySelector<HTMLElement>(`[data-entry-id="${CSS.escape(id ?? "")}"]`) ?? searchRef.current)?.focus(), 0);
  }
  function moveFocus(event: KeyboardEvent<HTMLElement>) {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    const rows = [...(listRef.current?.querySelectorAll<HTMLButtonElement>(".entry-row:not(:disabled)") ?? [])];
    if (!rows.length) return;
    event.preventDefault();
    const current = rows.indexOf(document.activeElement as HTMLButtonElement);
    const next = current < 0 ? (event.key === "ArrowDown" ? 0 : rows.length - 1)
      : event.key === "ArrowDown" ? Math.min(rows.length - 1, current + 1) : current - 1;
    if (next < 0) searchRef.current?.focus();
    else rows[next].focus();
  }
  function favoriteButton(entry: VaultEntrySummary) {
    const label = entry.favorite ? t.common.removeFavorite : t.common.addFavorite;
    return <button className={`icon-btn favorites-toggle ${entry.favorite ? "favorites-toggle--on" : ""}`} type="button" aria-pressed={Boolean(entry.favorite)}
      aria-label={label} data-tooltip={label} onClick={() => props.onSetEntryFavorite(entry.id, !entry.favorite)}><StarIcon filled={entry.favorite} /></button>;
  }

  const favoritesLabel = favoritesOnly ? t.common.showAll : t.common.showFavorites;
  const pinLabel = props.isAlwaysOnTop ? t.compact.unpin : t.menu.onTop;
  return <div className="compact-view" aria-busy={props.busy || props.isLoading}>
    <div className="compact-head">
      <div className="search-box">
        <SearchIcon />
        <input className="search-input" type="search" aria-label={t.common.search} placeholder={t.compact.search} ref={searchRef} value={searchTerm}
          onChange={(event) => { setSearchTerm(event.target.value); setDetailId(null); }}
          onKeyDown={(event) => {
            if (event.key === "Enter" && firstMatch) { event.preventDefault(); open(firstMatch.id); }
            else if (event.key === "ArrowDown") moveFocus(event);
          }} />
        {searchTerm && <button className="icon-btn" type="button" aria-label={t.common.clearSearch} onClick={() => { setSearchTerm(""); searchRef.current?.focus(); }}><CloseIcon /></button>}
      </div>
      <button ref={favoritesRef} className={`icon-btn favorites-toggle ${favoritesOnly ? "favorites-toggle--on" : ""}`} type="button" aria-pressed={favoritesOnly}
        aria-label={favoritesLabel} data-tooltip={favoritesLabel} onClick={() => { setFavoritesOnly(!favoritesOnly); setDetailId(null); }}><StarIcon filled={favoritesOnly} /></button>
      <button className={`icon-btn compact-pin ${props.isAlwaysOnTop ? "compact-pin--on" : ""}`} type="button" aria-pressed={props.isAlwaysOnTop}
        aria-label={pinLabel} data-tooltip={pinLabel} onClick={() => props.onAlwaysOnTopChange(!props.isAlwaysOnTop)}><PinIcon pinned={props.isAlwaysOnTop} /></button>
      <button className="icon-btn" type="button" aria-label={t.compact.normal} data-tooltip={t.compact.normalWithKey} onClick={props.onExitCompact}><ExpandIcon /></button>
    </div>
    {showingDetail && detailSummary ? <section className="compact-detail" aria-label={t.detail.label}
      onKeyDown={(event) => { if (event.key === "Escape") { event.preventDefault(); backToList(); } }}>
      <div className="compact-detail-head">
        <button className="icon-btn" type="button" aria-label={t.compact.back} data-tooltip={t.compact.backWithKey} onClick={backToList}><BackIcon /></button>
        <EntryIconBadge name={detailSummary.serviceName} icon={entryIcons[detailSummary.id]} />
        <div className="compact-detail-heading">
          <h1 className="compact-detail-title">{detailSummary.serviceName}</h1>
          <p className="inspector-meta">{entryTypeLabel(detailSummary.type)}</p>
        </div>
        {favoriteButton(detailSummary)}
      </div>
      {props.isLoadingDetail || selectedEntry?.id !== detailSummary.id ? <p className="empty-state-text" role="status">{t.common.opening}</p> :
        <EntryEditor key={selectedEntry.id} compact entry={selectedEntry} isEditing={false} busy={props.busy} isSaving={false} isGenerating={false}
          onDirtyChange={props.onDirtyChange} onGenerate={noGeneration} onSave={noSave} onCancel={noCancel}
          onCopy={(value, label) => props.onCopyToClipboard(value, label, selectedEntry.id)}
          onOpenUrl={() => props.onOpenUrl(selectedEntry.id)}
          onDragField={(field) => props.onDragField(selectedEntry.id, field)} canDragPassword={props.canDragPassword} onDragTooSoon={props.onDragTooSoon} />}
    </section> : <div className="entry-list compact-list" ref={listRef} onKeyDown={moveFocus}>
      {props.isLoading && <p className="empty-state-text" role="status">{t.common.loading}</p>}
      {!props.isLoading && groups.length === 0 && <div className="list-empty" role="status">
        <p>{search ? t.list.noMatch : favoritesOnly ? t.compact.noFavorite : t.compact.empty}</p>
        {search ? <button className="btn btn--small" type="button" onClick={() => { setSearchTerm(""); searchRef.current?.focus(); }}>{t.common.clearSearch}</button>
          : favoritesOnly && <button className="btn btn--small" type="button" onClick={() => { setFavoritesOnly(false); favoritesRef.current?.focus(); }}>{t.common.showAll}</button>}
      </div>}
      {!props.isLoading && groups.map((group) => <div key={group.name} role="group" aria-label={group.name}>
        <p className="list-section" aria-hidden="true">{group.name}</p>
        {group.items.map((entry) => <button key={entry.id} type="button" data-entry-id={entry.id} disabled={props.busy}
          className={`entry-row ${selectedEntry?.id === entry.id ? "entry-row--active" : ""}`} onClick={() => open(entry.id)}>
          <EntryIconBadge name={entry.serviceName} icon={entryIcons[entry.id]} />
          <span className="entry-info">
            <span className="entry-name">{entry.serviceName}</span>
            <span className="entry-login">{entrySubtitle(entry)}</span>
          </span>
          {entry.favorite && <span className="entry-favorite" role="img" aria-label={t.common.favorite}><StarIcon filled /></span>}
        </button>)}
      </div>)}
    </div>}
    <FeedbackToast errorMessage={props.errorMessage} copyNotice={props.copyNotice} />
  </div>;
}
