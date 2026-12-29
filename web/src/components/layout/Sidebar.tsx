import { NavLink } from "react-router";
import { cn } from "../../lib/cn";
import { useAuth } from "../../auth/useAuth";
import { useMe } from "../../api/ApiProvider";
import { useTheme } from "../../theme/useTheme";
import { useSandboxVisibility } from "../../features/sandbox/api";
import { Logo } from "../brand/Logo";
import { canSeeSettings, canView } from "../../lib/consolePermissions";
import type { ConsoleArea } from "../../api/types";

type NavGroup = "Access" | "Sandbox" | "Admin";

/** Render order of the sidebar's eyebrow-headed groups. */
const GROUPS: NavGroup[] = ["Access", "Sandbox", "Admin"];

interface NavItem {
  to: string;
  group: NavGroup;
  /** Match the path exactly, so a parent link is not lit on its children. */
  end?: boolean;
  label: string;
  /** Single-path 24x24 stroke glyph, matching the kit's lightweight line set. */
  icon: string;
  /** Only rendered for an admin, unless `area` or `roleVisible` admits the caller. */
  adminOnly?: boolean;
  /** An `adminOnly` item that also shows to a console viewer of this area. */
  area?: ConsoleArea;
  /** An `adminOnly` item that also shows to a holder of any Settings area. */
  roleVisible?: boolean;
  /** Only rendered once `/v1/me` says the Sandbox section is visible. */
  requiresSandbox?: boolean;
}

const NAV: NavItem[] = [
  {
    to: "/",
    group: "Access",
    // Without `end`, "/" matches every path and Home is always active.
    end: true,
    label: "Home",
    icon: "M3 10.5 12 3l9 7.5M5 9.5V21h14V9.5",
  },
  {
    to: "/requests",
    group: "Access",
    label: "Requests",
    icon: "M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01",
  },
  {
    to: "/explorer",
    group: "Access",
    label: "Explorer",
    icon: "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16ZM21 21l-4.35-4.35",
  },
  // Deliberately NOT adminOnly, unlike the three entries below it. Those are
  // gated because their endpoints 403 a non-admin, so the link would advertise
  // a dead end. This one is static documentation with no endpoint behind it —
  // and the people who most need it are exactly the non-admins who cannot see
  // the rest of this list.
  {
    to: "/mcp",
    group: "Access",
    label: "AI access",
    // A four-point sparkle: the closest thing in the kit's line set to "assistant".
    icon: "M12 3v4M12 17v4M5.5 5.5l2.5 2.5M15.5 15.5l2.5 2.5M3 12h4M17 12h4M5.5 18.5 8 16M15.5 8.5 18 6",
  },
  // The Sandbox group shows only when `sandbox.visible` is true. That is not
  // simply the rollout flag: a current holder, and an admin on an ISB-configured
  // deployment, stay visible with the flag off. Never gate on `accepting`, which
  // only pauses NEW requests. The /sandbox ROUTES gate themselves the same way
  // (SandboxGate); hiding the link is a courtesy, the API is the boundary.
  {
    to: "/sandbox/request",
    group: "Sandbox",
    label: "Request a sandbox",
    icon: "M12 5v14M5 12h14",
    requiresSandbox: true,
  },
  {
    to: "/sandbox",
    group: "Sandbox",
    // Without `end`, My sandbox would stay lit on /sandbox/request and /sandbox/admin.
    end: true,
    label: "My sandbox",
    icon: "M21 8 12 3 3 8v8l9 5 9-5V8ZM3 8l9 5 9-5M12 13v8",
    requiresSandbox: true,
  },
  {
    to: "/sandbox/admin",
    group: "Sandbox",
    label: "All sandboxes",
    icon: "M4 6h16M4 12h16M4 18h16",
    adminOnly: true,
    area: "sandboxes",
    requiresSandbox: true,
  },
  // `GET /v1/audit` admits an admin or a console `audit` viewer and 403s
  // everyone else, so showing this to anyone else advertises a dead end. The /audit ROUTE still
  // exists and renders the API's own error if reached directly — hiding the
  // link is a courtesy, not an authorization boundary. The API is the boundary.
  {
    to: "/audit",
    group: "Admin",
    label: "Audit log",
    icon: "M12 8v4l3 2M12 21a9 9 0 1 1 0-18 9 9 0 0 1 0 18Z",
    adminOnly: true,
    area: "audit",
  },
  {
    to: "/identity",
    group: "Admin",
    label: "Identity & access",
    icon: "M12 3 4 6v6c0 4 4 7 8 9 4-2 8-5 8-9V6l-8-3Zm-3 9 2 2 4-5",
    adminOnly: true,
  },
  {
    to: "/platform",
    group: "Admin",
    label: "Platform",
    icon: "M4 7h16M4 17h16M8 4v6m8 4v6",
    adminOnly: true,
  },
  // Admins and holders of any Settings area at read or above. Each
  // Settings section still gates on its own level, and SettingsPage renders
  // nothing for a user with no Settings area who navigates here directly.
  {
    to: "/settings",
    group: "Admin",
    label: "Settings",
    icon: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.6h.09A1.65 1.65 0 0 0 10 3.09V3a2 2 0 1 1 4 0v.09A1.65 1.65 0 0 0 15 4.6a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9v.09a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z",
    adminOnly: true,
    // Shown to an admin or a Settings area holder (see `canSeeSettings`).
    roleVisible: true,
  },
  // `GET /v1/workflows` admits an admin or a console `workflows` viewer, same
  // posture as Audit log above: showing this to anyone else would advertise a
  // dead end.
  // The /workflows ROUTE still exists and renders the API's own 403 if
  // reached directly.
  {
    to: "/workflows",
    group: "Admin",
    label: "Workflows",
    icon: "M4 6h16M4 12h10M4 18h7",
    adminOnly: true,
    area: "workflows",
  },
];

/**
 * Initials for the avatar chip, derived from the email local part.
 *
 * "alex.lee@example.org" -> "AL". Falls back to the first character, then
 * to nothing at all — the chip is decorative and the full address sits beside
 * it, so an odd-shaped address must never throw here.
 */
function initialsFor(email: string | null): string {
  if (!email) return "";
  const [local = ""] = email.split("@");
  const parts = local.split(/[._-]+/).filter(Boolean);
  if (parts.length === 0) return "";
  if (parts.length === 1) return parts[0]!.slice(0, 1).toUpperCase();
  return (parts[0]!.slice(0, 1) + parts[1]!.slice(0, 1)).toUpperCase();
}

export function Sidebar() {
  const { signOut } = useAuth();
  const me = useMe();
  const { theme, toggleTheme } = useTheme();

  // While identity is loading, `me.data` is undefined and gated items are
  // omitted. That is deliberate: showing the link and then retracting it is a
  // worse experience than it arriving a beat late.
  const isAdmin = me.data?.is_admin === true;
  const email = me.data?.email ?? null;
  // `visible` is false while `/v1/me` loads or errors, so the Sandbox group
  // never flashes in and retracts.
  const { visible: sandboxVisible } = useSandboxVisibility();
  const items = NAV.filter(
    (item) =>
      (!item.adminOnly ||
        isAdmin ||
        (item.area !== undefined && canView(me.data, item.area)) ||
        (item.roleVisible && canSeeSettings(me.data))) &&
      (!item.requiresSandbox || sandboxVisible),
  );
  // A group with no visible items renders no heading either.
  const groups = GROUPS.map((group) => ({
    group,
    items: items.filter((item) => item.group === group),
  })).filter((g) => g.items.length > 0);

  return (
    <div className="sticky top-0 z-10 flex h-screen w-[236px] shrink-0 flex-col border-r border-border-subtle bg-surface">
      <div className="border-b border-border-subtle px-5 pt-5.5 pb-4.5">
        <Logo />
        <div className="mt-3 font-eyebrow text-[11px] font-bold tracking-[0.14em] uppercase text-ink-muted">
          Cloud Access Console
        </div>
      </div>
      <nav aria-label="Primary" className="flex-1 overflow-y-auto px-2.5 py-3">
        {groups.map(({ group, items: groupItems }, index) => (
          <div key={group} className={index === 0 ? undefined : "mt-4"}>
            <div
              id={`nav-group-${group.toLowerCase()}`}
              className="mb-1.5 px-3 font-eyebrow text-[11px] font-bold tracking-[0.14em] uppercase text-ink-muted"
            >
              {group}
            </div>
            <ul aria-labelledby={`nav-group-${group.toLowerCase()}`} className="space-y-0.5">
              {groupItems.map((item) => (
                <li key={item.to}>
                  <NavLink
                    to={item.to}
                    end={item.end === true}
                    className={({ isActive }) =>
                      cn(
                        "flex items-center gap-2.5 rounded-lg border-l-2 px-3 py-2.5 text-sm transition-colors",
                        isActive
                          ? "border-accent bg-surface-raised font-bold text-ink"
                          : "border-transparent text-ink-muted hover:bg-surface-raised hover:text-ink",
                      )
                    }
                  >
                    <svg
                      aria-hidden="true"
                      width="15"
                      height="15"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="1.8"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      className="shrink-0 opacity-80"
                    >
                      <path d={item.icon} />
                    </svg>
                    {item.label}
                  </NavLink>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </nav>
      <div className="border-t border-border-subtle px-4 py-3.5">
        <div className="flex items-center gap-2">
          <div
            aria-hidden="true"
            className="flex size-7 shrink-0 items-center justify-center rounded-full bg-gradient-to-br from-accent to-cyan text-[11px] font-bold text-white"
          >
            {initialsFor(email)}
          </div>
          <div className="min-w-0">
            <p className="truncate text-xs text-ink-dim" title={email ?? undefined}>
              {email}
            </p>
            {isAdmin && (
              <span className="font-eyebrow text-[9px] font-bold tracking-[0.12em] text-status-live">
                ADMIN · SSO
              </span>
            )}
          </div>
        </div>
        <div className="mt-2.5 flex gap-2">
          <button
            type="button"
            onClick={toggleTheme}
            className="h-7 flex-1 rounded-full border border-border-subtle text-[11px] font-bold text-ink-dim transition-colors hover:border-accent hover:text-ink"
          >
            {/* Names the destination, not the current state: a control labelled
                with what it will DO is the unambiguous reading. */}
            {theme === "dark" ? "Light mode" : "Dark mode"}
          </button>
          <button
            type="button"
            onClick={() => void signOut()}
            className="h-7 flex-1 rounded-full border border-border-subtle text-[11px] font-bold text-ink-dim transition-colors hover:border-accent hover:text-ink"
          >
            Sign out
          </button>
        </div>
      </div>
    </div>
  );
}
