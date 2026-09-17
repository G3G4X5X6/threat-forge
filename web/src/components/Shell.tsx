import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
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
  const toast = useUi((s) => s.toast);
  const qc = useQueryClient();
  const [accountOpen, setAccountOpen] = useState(false);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");

  const changePassword = useMutation({
    mutationFn: () =>
      client.changePassword({
        current_password: currentPassword,
        new_password: newPassword,
      }),
    onSuccess: () => {
      setCurrentPassword("");
      setNewPassword("");
      setAccountOpen(false);
      toast("Password updated");
    },
    onError: (err: Error) => toast(err.message),
  });

  const verifyEmail = useMutation({
    mutationFn: async () => {
      const issued = await client.requestEmailVerification();
      await client.confirmEmailVerification(issued.token);
      return issued;
    },
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ["me"] });
      toast("Email verified");
    },
    onError: (err: Error) => toast(err.message),
  });

  const logoutAll = useMutation({
    mutationFn: () => client.logoutAll(),
    onSuccess: () => {
      setToken(null);
      window.location.assign("/login");
    },
    onError: (err: Error) => toast(err.message),
  });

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
                  <div className="kicker">
                    {user.role}
                    {user.email_verified ? " · verified" : " · unverified"}
                  </div>
                </div>
                {!user.email_verified && (
                  <DropdownMenu.Item
                    className="menu-item"
                    disabled={verifyEmail.isPending}
                    onSelect={(e) => {
                      e.preventDefault();
                      verifyEmail.mutate();
                    }}
                  >
                    Verify email
                  </DropdownMenu.Item>
                )}
                <DropdownMenu.Item
                  className="menu-item"
                  onSelect={(e) => {
                    e.preventDefault();
                    setAccountOpen(true);
                  }}
                >
                  Change password
                </DropdownMenu.Item>
                <DropdownMenu.Item
                  className="menu-item"
                  disabled={logoutAll.isPending}
                  onSelect={(e) => {
                    e.preventDefault();
                    logoutAll.mutate();
                  }}
                >
                  Sign out all devices
                </DropdownMenu.Item>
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
      {accountOpen && (
        <div className="command-overlay" role="presentation" onClick={() => setAccountOpen(false)}>
          <form
            className="command-panel"
            style={{ padding: 16, display: "grid", gap: 10 }}
            onClick={(e) => e.stopPropagation()}
            onSubmit={(e) => {
              e.preventDefault();
              changePassword.mutate();
            }}
          >
            <strong className="display" style={{ fontSize: 20 }}>
              Change password
            </strong>
            <label className="field">
              <span>Current password</span>
              <input
                type="password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                required
                autoFocus
              />
            </label>
            <label className="field">
              <span>New password</span>
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                required
                minLength={8}
              />
            </label>
            <div className="row">
              <button className="btn btn-primary" type="submit" disabled={changePassword.isPending}>
                Save
              </button>
              <button className="btn" type="button" onClick={() => setAccountOpen(false)}>
                Cancel
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
