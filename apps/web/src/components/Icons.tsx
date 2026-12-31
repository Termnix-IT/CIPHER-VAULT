import type { ReactNode } from "react";

function Icon({ children }: { children: ReactNode }) {
  return <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{children}</svg>;
}

export const LockIcon = () => <Icon><rect x="5" y="11" width="14" height="10" rx="2" /><path d="M8 11V8a4 4 0 0 1 8 0v3" /></Icon>;
export const FaceScanIcon = () => <Icon><path d="M4 8V6a2 2 0 0 1 2-2h2M16 4h2a2 2 0 0 1 2 2v2M20 16v2a2 2 0 0 1-2 2h-2M8 20H6a2 2 0 0 1-2-2v-2" /><path d="M9 9.5v1M15 9.5v1M9 15c1.8 1.5 4.2 1.5 6 0" /></Icon>;
export const PlusIcon = () => <Icon><path d="M12 5v14M5 12h14" /></Icon>;
export const FolderPlusIcon = () => <Icon><path d="M3 7a2 2 0 0 1 2-2h4l2 2.5h8a2 2 0 0 1 2 2V18a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" /><path d="M12 10.5v6M9 13.5h6" /></Icon>;
export const SearchIcon = () => <Icon><circle cx="11" cy="11" r="6" /><path d="m20 20-4.5-4.5" /></Icon>;
export const CloseIcon = () => <Icon><path d="M6 6l12 12M18 6 6 18" /></Icon>;
export const CopyIcon = () => <Icon><rect x="9" y="9" width="11" height="11" rx="2" /><path d="M15 9V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h3" /></Icon>;
export const CheckIcon = () => <Icon><path d="m5 12 4 4L19 6" /></Icon>;
export const EyeIcon = ({ crossed = false }: { crossed?: boolean }) => <Icon>
  <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z" /><circle cx="12" cy="12" r="3" />{crossed && <path d="m3 3 18 18" />}
</Icon>;
export const ChevronIcon = () => <Icon><path d="m6 9 6 6 6-6" /></Icon>;
// Window buttons, drawn on a 10 px grid with 1 px lines as Windows draws its own.
function CaptionIcon({ children }: { children: ReactNode }) {
  return <svg viewBox="0 0 10 10" width="10" height="10" fill="none" stroke="currentColor" strokeWidth="1" aria-hidden="true">{children}</svg>;
}
export const MinimizeIcon = () => <CaptionIcon><path d="M0 5.5h10" /></CaptionIcon>;
export const MaximizeIcon = () => <CaptionIcon><rect x=".5" y=".5" width="9" height="9" /></CaptionIcon>;
export const RestoreIcon = () => <CaptionIcon><rect x=".5" y="2.5" width="7" height="7" /><path d="M2.5 2.5V.5h7v7h-2" /></CaptionIcon>;
export const WindowCloseIcon = () => <CaptionIcon><path d="M.5.5l9 9M9.5.5l-9 9" /></CaptionIcon>;
export const FileIcon = () => <Icon><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z" /><path d="M14 3v5h5" /></Icon>;
// Title bar. The same 24 px grid and 1.7 px line as the icons above.
export const SidebarIcon = ({ collapsed = false }: { collapsed?: boolean }) => <Icon>
  <rect x="3" y="4" width="18" height="16" rx="2" /><path d="M9 4v16" />{collapsed ? <path d="m13 10 2 2-2 2" /> : <path d="m16 10-2 2 2 2" />}
</Icon>;
export const EntriesIcon = () => <Icon><rect x="4" y="3" width="16" height="18" rx="2" /><path d="M8 8h8M8 12h8M8 16h5" /></Icon>;
export const WrenchIcon = () => <Icon><path d="M12.5 9.9A5 5 0 0 1 18.8 3.5L16.4 5.9l1.7 1.7 2.4-2.4A5 5 0 0 1 14.1 11.5L5.4 20.2a1.2 1.2 0 0 1-1.6-1.6Z" /></Icon>;
export const HelpIcon = () => <Icon><circle cx="12" cy="12" r="9" /><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6v.6" /><path d="M12 17h.01" /></Icon>;
export const GripIcon = () => <Icon><circle cx="9" cy="6" r="1" /><circle cx="15" cy="6" r="1" /><circle cx="9" cy="12" r="1" /><circle cx="15" cy="12" r="1" /><circle cx="9" cy="18" r="1" /><circle cx="15" cy="18" r="1" /></Icon>;
export const ImageIcon = () => <Icon><rect x="3" y="4" width="18" height="16" rx="2" /><circle cx="9" cy="10" r="2" /><path d="m21 16-5-5-9 9" /></Icon>;
// Favorites, the compact view and opening a URL. The star is filled for a favorite.
export const StarIcon = ({ filled = false }: { filled?: boolean }) => <svg viewBox="0 0 24 24" fill={filled ? "currentColor" : "none"} stroke="currentColor"
  strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="m12 3.5 2.6 5.3 5.9.9-4.3 4.1 1 5.8-5.2-2.8-5.2 2.8 1-5.8-4.3-4.1 5.9-.9z" /></svg>;
export const PinIcon = ({ pinned = false }: { pinned?: boolean }) => <Icon>
  <path d="M9 4h6l-1 6 3 3H7l3-3z" fill={pinned ? "currentColor" : "none"} /><path d="M12 13v7" />
</Icon>;
export const ExternalLinkIcon = () => <Icon><path d="M14 4h6v6" /><path d="M20 4 11 13" /><path d="M18 14v4a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4" /></Icon>;
export const CompactIcon = () => <Icon><rect x="7" y="3" width="10" height="18" rx="2" /><path d="M10 7h4M10 11h4" /></Icon>;
export const ExpandIcon = () => <Icon><rect x="3" y="4" width="18" height="16" rx="2" /><path d="M9 4v16" /><path d="m13 10 2 2-2 2" /></Icon>;
/** The 表示 menu: a screen, so it is never mistaken for the eye that reveals a secret. */
export const DisplayIcon = () => <Icon><rect x="3" y="4" width="18" height="12" rx="2" /><path d="M9 20h6M12 16v4" /></Icon>;
/** The settings for the window: a frame with its title bar. */
export const WindowIcon = () => <Icon><rect x="3" y="4" width="18" height="16" rx="2" /><path d="M3 9h18M6.5 6.5h.01" /></Icon>;
export const ArrowRightIcon = () => <Icon><path d="M4 12h15M13.5 6.5 19 12l-5.5 5.5" /></Icon>;
export const BackIcon = () => <Icon><path d="m15 6-6 6 6 6" /></Icon>;
// The detail heading's edit and delete.
export const PencilIcon = () => <Icon><path d="M4 20h4L18.6 9.4a2.1 2.1 0 0 0-3-3L5 17z" /><path d="m14 8 3 3" /></Icon>;
export const TrashIcon = () => <Icon><path d="M4 7h16" /><path d="M9 7V4.8a.8.8 0 0 1 .8-.8h4.4a.8.8 0 0 1 .8.8V7" /><path d="m6 7 1 12.2A2 2 0 0 0 9 21h6a2 2 0 0 0 2-1.8L18 7" /><path d="M10 11v6M14 11v6" /></Icon>;
export const InfoIcon = () => <Icon><circle cx="12" cy="12" r="9" /><path d="M12 11v5.5M12 7.8h.01" /></Icon>;
export const DownloadIcon = () => <Icon><path d="M12 4v11M7.5 10.5 12 15l4.5-4.5" /><path d="M5 19h14" /></Icon>;
export const WarningIcon = () =><Icon><path d="M10.3 4.2 2.8 17.5A2 2 0 0 0 4.5 20.5h15a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0Z" /><path d="M12 9.5v4.5M12 17.2h.01" /></Icon>;
