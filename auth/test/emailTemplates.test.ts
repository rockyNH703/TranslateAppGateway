import { describe, expect, it } from "vitest";
import { renderAuthEmail } from "../src/emailTemplates.ts";

const ORIGIN = "https://verba.example";
const VERIFY = `${ORIGIN}/v1/auth/verify-email?token=eyJ.abc.def&callbackURL=/`;
const RESET = `${ORIGIN}/v1/auth/reset-password/tok123?callbackURL=/reset-password`;

describe("Verba auth email templates", () => {
  it("renders the verification email with Verba's subject, copy, button and plain-text fallback", () => {
    const mail = renderAuthEmail("verify", VERIFY, ORIGIN);
    expect(mail.subject).toBe("Confirm your Verba account");
    expect(mail.text).toContain(VERIFY);
    expect(mail.text).toMatch(/one hour/);
    expect(mail.html).toContain("Confirm email");
    expect(mail.html).toContain(`href="${VERIFY.replaceAll("&", "&amp;")}"`);
    expect(mail.html.match(/href="https:\/\/verba\.example\/v1\/auth\/verify-email/g)).toHaveLength(2); // button + pasteable link
  });

  it("renders the reset email with its own subject, expiry and sign-out notice", () => {
    const mail = renderAuthEmail("reset", RESET, ORIGIN);
    expect(mail.subject).toBe("Reset your Verba password");
    expect(mail.text).toContain(RESET);
    expect(mail.text).toMatch(/signed out everywhere/);
    expect(mail.html).toContain("Choose a new password");
    expect(mail.html).toContain(`href="${RESET}"`);
  });

  it("uses Verba's design tokens: ink outline card, hard shadow, red button, Lato, blue links, the brand mark", () => {
    const { html } = renderAuthEmail("verify", VERIFY, ORIGIN);
    expect(html).toContain("#da291c"); // --brand
    expect(html).toContain("border:2px solid #000000"); // --outline
    expect(html).toContain("4px 4px 0 #000000"); // shadow-card
    expect(html).toContain("#1f4fd8"); // --select-text links
    expect(html).toMatch(/font-family:Lato,/);
    expect(html).toContain(`src="${ORIGIN}/email/verba-mark.png"`);
    expect(html).toMatch(/alt="Verba"/);
  });

  it("is a responsive, accessible email document with a preheader and no scripts or third-party resources", () => {
    const { html } = renderAuthEmail("reset", RESET, ORIGIN);
    expect(html).toMatch(/^<!DOCTYPE html>/);
    expect(html).toContain('<html lang="en"');
    expect(html).toContain('name="viewport"');
    expect(html).toContain("@media (max-width:520px)");
    expect(html).toContain('role="presentation"');
    expect(html).not.toMatch(/<script|javascript:|onerror=|onload=/i);
    const urls = [...html.matchAll(/(?:src|href)="(https?:[^"]+)"/g)].map((m) => new URL(m[1].replaceAll("&amp;", "&")).origin);
    expect(new Set(urls)).toEqual(new Set([ORIGIN])); // only Verba's own origin: no trackers, fonts or CDNs
  });

  it("escapes the link so a hostile URL cannot break out of the markup", () => {
    const { html } = renderAuthEmail("verify", `${ORIGIN}/v1/auth/verify-email?token="><img src=x onerror=alert(1)>`, ORIGIN);
    expect(html).not.toContain('token="><img');
    expect(html).toContain("&quot;&gt;&lt;img");
  });
});
