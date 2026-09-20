import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import type { AuthUser, MfaEnrollment } from "../api";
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
  const dismiss = useUi((s) => s.dismiss);
  const qc = useQueryClient();
  const [accountOpen, setAccountOpen] = useState(false);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [mfaOpen, setMfaOpen] = useState(false);
  const [mfaCode, setMfaCode] = useState("");
  const [mfaPassword, setMfaPassword] = useState("");
  const [enrollment, setEnrollment] = useState<MfaEnrollment | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);

  const mfaStatus = useQuery({
    queryKey: ["mfa"],
    queryFn: client.mfaStatus,
    enabled: mfaOpen,
  });

  const openMfa = () => {
    setMfaCode("");
    setMfaPassword("");
    setEnrollment(null);
    setRecoveryCodes([]);
    setMfaOpen(true);
  };

  const mfaEnroll = useMutation({
    mutationFn: () => client.mfaEnroll(),
    onSuccess: (data) => {
      setEnrollment(data);
      setMfaCode("");
      setRecoveryCodes([]);
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  const mfaConfirm = useMutation({
    mutationFn: () => client.mfaConfirm({ code: mfaCode }),
    onSuccess: async (data) => {
      setRecoveryCodes(data.recovery_codes);
      setEnrollment(null);
      setMfaCode("");
      await qc.invalidateQueries({ queryKey: ["mfa"] });
      toast("Two-factor authentication enabled");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

  const mfaDisable = useMutation({
    mutationFn: () => client.mfaDisable({ password: mfaPassword, code: mfaCode }),
    onSuccess: async () => {
      setMfaPassword("");
      setMfaCode("");
      await qc.invalidateQueries({ queryKey: ["mfa"] });
      toast("Two-factor authentication disabled");
    },
    onError: (err: Error) => toast(err.message, "error"),
  });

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
    onError: (err: Error) => toast(err.message, "error"),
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
    onError: (err: Error) => toast(err.message, "error"),
  });

  const logoutAll = useMutation({
    mutationFn: () => client.logoutAll(),
    onSuccess: () => {
      setToken(null);
      window.location.assign("/login");
    },
    onError: (err: Error) => toast(err.message, "error"),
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
                  onSelect={(e) => {
                    e.preventDefault();
                    openMfa();
                  }}
                >
                  Two-factor authentication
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
      <div className="toast-stack" aria-live="polite" aria-atomic="false">
        {toasts.map((t) => (
          <div key={t.id} className={`toast toast-${t.level}`} role={t.level === "error" ? "alert" : "status"}>
            <span className="grow">{t.message}</span>
            <button className="toast-close" type="button" aria-label="Dismiss" onClick={() => dismiss(t.id)}>
              ×
            </button>
          </div>
        ))}
      </div>
      {accountOpen && (
        <div className="command-overlay" role="presentation" onClick={() => setAccountOpen(false)}>
          <form
            className="command-panel dialog-panel"
            role="dialog"
            aria-modal="true"
            aria-label="Change password"
            onClick={(e) => e.stopPropagation()}
            onSubmit={(e) => {
              e.preventDefault();
              changePassword.mutate();
            }}
          >
            <strong className="display">Change password</strong>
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
                {changePassword.isPending ? "Saving…" : "Save"}
              </button>
              <button className="btn" type="button" onClick={() => setAccountOpen(false)}>
                Cancel
              </button>
            </div>
          </form>
        </div>
      )}
      {mfaOpen && (
        <div className="command-overlay" role="presentation" onClick={() => setMfaOpen(false)}>
          <div
            className="command-panel dialog-panel"
            role="dialog"
            aria-modal="true"
            aria-label="Two-factor authentication"
            onClick={(e) => e.stopPropagation()}
          >
            <strong className="display">Two-factor authentication</strong>
            {mfaStatus.isLoading && (
              <p className="busy" role="status">
                Loading…
              </p>
            )}
            {mfaStatus.isError && <p className="error">{(mfaStatus.error as Error).message}</p>}
            {mfaStatus.data && !mfaStatus.data.available && (
              <p className="kicker">
                Unavailable: the server has no THREAT_MODEL_ENCRYPTION_KEY, so a TOTP secret cannot
                be stored encrypted. Set it and restart to enable this.
              </p>
            )}
            {mfaStatus.data?.available && mfaStatus.data.enabled && (
              <>
                <p className="kicker">
                  Enabled{mfaStatus.data.confirmed_at ? ` since ${mfaStatus.data.confirmed_at}` : ""}.{" "}
                  {mfaStatus.data.recovery_codes_remaining} recovery code(s) remaining.
                </p>
                <label className="field">
                  <span>Password</span>
                  <input
                    type="password"
                    value={mfaPassword}
                    onChange={(e) => setMfaPassword(e.target.value)}
                  />
                </label>
                <label className="field">
                  <span>Code (authenticator or recovery)</span>
                  <input
                    className="mono"
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                  />
                </label>
                <div className="row">
                  <button
                    className="btn btn-primary"
                    type="button"
                    disabled={mfaDisable.isPending || !mfaPassword || !mfaCode}
                    onClick={() => mfaDisable.mutate()}
                  >
                    Disable
                  </button>
                  <button className="btn" type="button" onClick={() => setMfaOpen(false)}>
                    Close
                  </button>
                </div>
              </>
            )}
            {mfaStatus.data?.available && !mfaStatus.data.enabled && enrollment === null && recoveryCodes.length === 0 && (
              <>
                <p className="kicker">
                  Add a second factor to the local password sign-in. Codes follow RFC 6238 with ±1
                  step of clock drift.
                </p>
                <div className="row">
                  <button
                    className="btn btn-primary"
                    type="button"
                    disabled={mfaEnroll.isPending}
                    onClick={() => mfaEnroll.mutate()}
                  >
                    {mfaEnroll.isPending ? "Preparing…" : "Enable"}
                  </button>
                  <button className="btn" type="button" onClick={() => setMfaOpen(false)}>
                    Close
                  </button>
                </div>
              </>
            )}
            {enrollment && (
              <>
                <p className="kicker">
                  Add this secret to your authenticator, then confirm with a generated code. The
                  secret is stored encrypted and shown only once.
                </p>
                <label className="field">
                  <span>Secret (base32)</span>
                  <input className="mono" readOnly value={enrollment.secret} />
                </label>
                <label className="field">
                  <span>Provisioning URI</span>
                  <input className="mono" readOnly value={enrollment.otpauth_uri} />
                </label>
                <label className="field">
                  <span>Code</span>
                  <input
                    className="mono"
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    autoFocus
                  />
                </label>
                <div className="row">
                  <button
                    className="btn btn-primary"
                    type="button"
                    disabled={mfaConfirm.isPending || !mfaCode}
                    onClick={() => mfaConfirm.mutate()}
                  >
                    Confirm
                  </button>
                  <button
                    className="btn"
                    type="button"
                    onClick={() => {
                      setEnrollment(null);
                      setMfaCode("");
                    }}
                  >
                    Cancel
                  </button>
                </div>
              </>
            )}
            {recoveryCodes.length > 0 && (
              <>
                <p className="kicker">
                  Save these recovery codes now. Each works once and they are never shown again.
                </p>
                <ul className="mono explain-list">
                  {recoveryCodes.map((value) => (
                    <li key={value}>{value}</li>
                  ))}
                </ul>
                <button
                  className="btn btn-primary"
                  type="button"
                  onClick={() => {
                    setRecoveryCodes([]);
                    setMfaOpen(false);
                  }}
                >
                  Done
                </button>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
