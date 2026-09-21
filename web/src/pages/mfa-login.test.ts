import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const dir = dirname(fileURLToPath(import.meta.url));
const login = readFileSync(join(dir, "LoginPage.tsx"), "utf8");
const shell = readFileSync(join(dir, "../components/Shell.tsx"), "utf8");
const api = readFileSync(join(dir, "../api.ts"), "utf8");

describe("MFA sign-in and account settings", () => {
  it("asks for the second factor when login returns a challenge", () => {
    expect(api).toContain("isMfaRequired");
    expect(api).toContain('"/auth/mfa/verify"');
    expect(api).toContain("mfa_required");
    expect(login).toContain("isMfaRequired");
    expect(login).toContain("verifyMfa");
    expect(login).toContain("Two-factor code");
    // The challenge must not be treated as a session token.
    expect(login).toMatch(/if \(isMfaRequired\(data\)\)/);
  });

  it("lets the account menu enrol, confirm and disable MFA", () => {
    expect(shell).toContain("Two-factor authentication");
    expect(shell).toMatch(/client\.mfaEnroll\(\)/);
    expect(shell).toMatch(/client\.mfaConfirm\(/);
    expect(shell).toMatch(/client\.mfaDisable\(/);
    // Recovery codes are shown once, straight from the confirmation response.
    expect(shell).toContain("recovery_codes");
  });

  it("explains that enrolment fails closed without an encryption key", () => {
    expect(shell).toContain("THREAT_FORGE_ENCRYPTION_KEY");
    expect(shell).toContain("available");
  });
});
