import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import type { AuthUser } from "../api";
import { client, setToken } from "../api";
import { useUi } from "../store";
import CommandPalette from "./CommandPalette";

export default function Shell({
  user,
  children,
  actions,
  title,
}: {
  user?: AuthUser;
  children: ReactNode;
  actions?: ReactNode;
  title?: string;
}) {
  const toasts = useUi((s) => s.toasts);
  return (
    <div className="shell">
      <header className="topbar">
        <a className="skip" href="#main">
          Skip to content
        </a>
        <Link to="/projects" className="brand">
          Threat Forge
        </Link>
        {title && <strong>{title}</strong>}
        <div className="grow" />
        {user && (
          <Link to="/projects" className="nav-link">
            Projects
          </Link>
        )}
        {user && (
          <Link to="/findings" className="nav-link">
            Findings
          </Link>
        )}
        {user && (
          <Link to="/admin" className="nav-link">
            Admin
          </Link>
        )}
        {actions && <div className="toolstrip">{actions}</div>}
        {user && (
          <DropdownMenu.Root>
            <DropdownMenu.Trigger className="btn" aria-label="Account menu">
              {user.display_name}
            </DropdownMenu.Trigger>
            <DropdownMenu.Portal>
              <DropdownMenu.Content className="menu" align="end" sideOffset={6}>
                <div className="menu-meta">
                  {user.email}
                  <div className="kicker">{user.role}</div>
                </div>
                <DropdownMenu.Item
                  className="menu-item"
                  onSelect={() => {
                    setToken(null);
                    void client.logout();
                    window.location.assign("/login");
                  }}
                >
                  Sign out
                </DropdownMenu.Item>
              </DropdownMenu.Content>
            </DropdownMenu.Portal>
          </DropdownMenu.Root>
        )}
      </header>
      <main id="main">{children}</main>
      <CommandPalette />
      <div className="toast-stack" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className="toast">
            {t.message}
          </div>
        ))}
      </div>
    </div>
  );
}
