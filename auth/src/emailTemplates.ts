/**
 * Verba's account emails (verification, password reset) in the web app's design language (web repo DESIGN_SYSTEM.md):
 * white page, a white card with a 2px ink outline and a hard 4px offset shadow, a red eyebrow, a Lato 900 heading,
 * muted body text, a red tactile button, blue underlined links and the brand mark. Built for email clients: tables,
 * inline styles, no web fonts or scripts, nothing loaded from anywhere but Verba's own origin (the mark), and a
 * plain-text part with the same words. Every link is the one Better Auth generated; it is HTML-escaped, never altered.
 */
import type { Email } from "./email.ts";

export type AuthEmailKind = "verify" | "reset" | "password-changed" | "mfa-on" | "mfa-off" | "mfa-codes";

interface Copy {
  subject: string;
  preheader: string;
  eyebrow: string;
  heading: string;
  intro: string;
  button: string;
  note: string;
}

const COPY: Record<AuthEmailKind, Copy> = {
  verify: {
    subject: "Confirm your Verba account",
    preheader: "Confirm your email address to finish creating your Verba account.",
    eyebrow: "Confirm your email",
    heading: "Welcome to Verba",
    intro: "Confirm that this is your email address to finish creating your account. The button signs you in.",
    button: "Confirm email",
    note: "This link works for one hour. If you didn't create a Verba account, you can ignore this email.",
  },
  reset: {
    subject: "Reset your Verba password",
    preheader: "Choose a new password for your Verba account. The link works for one hour.",
    eyebrow: "Password reset",
    heading: "Reset your password",
    intro: "Someone asked to reset the password of your Verba account. Choose a new one with the button below.",
    button: "Choose a new password",
    note: "This link works once, for one hour. After the change you're signed out everywhere. If it wasn't you, ignore this email: your password stays the same.",
  },
  "mfa-on": {
    subject: "Two-step verification is on",
    preheader: "Your Verba account now asks for a code from your authenticator app.",
    eyebrow: "Security notice",
    heading: "Two-step verification is on",
    intro: "Your Verba account now asks for a code from your authenticator app when you sign in. Keep your backup codes somewhere safe.",
    button: "Reset my password",
    note: "If this wasn't you, reset your password now: someone may have your password.",
  },
  "mfa-off": {
    subject: "Two-step verification was turned off",
    preheader: "Your Verba account no longer asks for a code when you sign in.",
    eyebrow: "Security notice",
    heading: "Two-step verification was turned off",
    intro: "Your Verba account no longer asks for a code from your authenticator app when you sign in.",
    button: "Reset my password",
    note: "If this wasn't you, reset your password now and turn two-step verification on again.",
  },
  "mfa-codes": {
    subject: "New Verba backup codes",
    preheader: "New backup codes were created for your Verba account; the old ones no longer work.",
    eyebrow: "Security notice",
    heading: "New backup codes were created",
    intro: "New backup codes for two-step verification were created for your Verba account. The old ones no longer work.",
    button: "Reset my password",
    note: "If this wasn't you, reset your password now.",
  },
  // Security notice after a password change or reset; its button leads to "Forgot password" (no token in it).
  "password-changed": {
    subject: "Your Verba password was changed",
    preheader: "The password of your Verba account was just changed and your other devices were signed out.",
    eyebrow: "Security notice",
    heading: "Your password was changed",
    intro: "The password of your Verba account was just changed, and every other device was signed out.",
    button: "Reset my password",
    note: "If this was you, there's nothing to do. If it wasn't, reset your password now and check the security of your email account.",
  },
};

// Design tokens (light theme; email clients are asked for light mode).
const T = {
  page: "#ffffff",
  card: "#ffffff",
  ink: "#000000",
  muted: "#4d4d4d",
  hairline: "#e5e5e5",
  brand: "#da291c",
  brandStrong: "#c5251a",
  onBrand: "#ffffff",
  link: "#1f4fd8",
  font: "Lato,'Helvetica Neue',Helvetica,Arial,sans-serif",
} as const;

const escapeHtml = (s: string): string =>
  s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");

/** Subject, plain text and HTML of one account email. `origin` is the app's public origin (serves the brand mark). */
export function renderAuthEmail(kind: AuthEmailKind, url: string, origin: string): Required<Omit<Email, "to">> {
  const c = COPY[kind];
  const text = `${c.heading}\n\n${c.intro}\n\n${c.button}: ${url}\n\n${c.note}\n\n-- \nVerba. You received this email because this address was used on Verba. Verba never asks for your password by email.`;
  return { subject: c.subject, text, html: html(c, escapeHtml(url), escapeHtml(`${origin}/email/verba-mark.png`)) };
}

function html(c: Copy, href: string, mark: string): string {
  const p = `margin:0;font-family:${T.font};`;
  return `<!DOCTYPE html>
<html lang="en" xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="x-apple-disable-message-reformatting">
<meta name="color-scheme" content="light">
<meta name="supported-color-schemes" content="light">
<title>${escapeHtml(c.subject)}</title>
<style>
:root{color-scheme:light;supported-color-schemes:light}
body{margin:0;padding:0;-webkit-text-size-adjust:100%;-ms-text-size-adjust:100%}
a{color:${T.link}}
@media (max-width:520px){
  .v-outer{padding:20px 12px !important}
  .v-card{padding:24px 20px !important}
  .v-h1{font-size:24px !important}
  .v-btn{width:100% !important}
  .v-btn a{display:block !important;text-align:center !important}
}
</style>
</head>
<body style="margin:0;padding:0;background:${T.page};">
<div role="article" aria-roledescription="email" aria-label="${escapeHtml(c.subject)}" lang="en">
<div style="display:none;max-height:0;max-width:0;overflow:hidden;opacity:0;mso-hide:all;">${escapeHtml(c.preheader)}&#847;&zwnj;&nbsp;&#847;&zwnj;&nbsp;&#847;&zwnj;&nbsp;</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:${T.page};">
<tr><td align="center" class="v-outer" style="padding:40px 16px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:480px;">
<tr><td style="padding:0 0 24px 2px;">
<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>
<td style="vertical-align:middle;"><img src="${mark}" width="34" height="34" alt="Verba" style="display:block;border:0;outline:none;width:34px;height:34px;"></td>
<td style="vertical-align:middle;padding-left:10px;font-family:${T.font};font-size:22px;line-height:1;font-weight:900;letter-spacing:-0.02em;color:${T.ink};">Verba</td>
</tr></table>
</td></tr>
<tr><td class="v-card" style="background:${T.card};border:2px solid ${T.ink};border-radius:12px;box-shadow:4px 4px 0 ${T.ink};padding:32px;">
<p style="${p}font-size:12px;line-height:16px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:${T.brandStrong};">${escapeHtml(c.eyebrow)}</p>
<h1 class="v-h1" style="${p}padding:8px 0 12px;font-size:28px;line-height:1.2;font-weight:900;letter-spacing:-0.01em;color:${T.ink};">${escapeHtml(c.heading)}</h1>
<p style="${p}padding:0 0 24px;font-size:16px;line-height:24px;color:${T.muted};">${escapeHtml(c.intro)}</p>
<table role="presentation" cellpadding="0" cellspacing="0" border="0" class="v-btn"><tr>
<td bgcolor="${T.brand}" style="background:${T.brand};border:2px solid ${T.ink};border-radius:6px;box-shadow:3px 3px 0 ${T.ink};">
<a href="${href}" target="_blank" style="display:inline-block;padding:14px 24px;font-family:${T.font};font-size:16px;line-height:20px;font-weight:700;color:${T.onBrand};text-decoration:none;border-radius:6px;">${escapeHtml(c.button)}</a>
</td></tr></table>
<p style="${p}padding:24px 0 0;font-size:14px;line-height:21px;color:${T.muted};">${escapeHtml(c.note)}</p>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td style="padding:24px 0 0;"><div style="border-top:1px solid ${T.hairline};font-size:0;line-height:0;">&nbsp;</div></td></tr></table>
<p style="${p}padding:16px 0 0;font-size:13px;line-height:20px;color:${T.muted};">Button not working? Paste this link into your browser:</p>
<p style="${p}padding:4px 0 0;font-size:13px;line-height:20px;word-break:break-all;"><a href="${href}" target="_blank" style="color:${T.link};font-weight:700;text-decoration:underline;">${href}</a></p>
</td></tr>
<tr><td style="padding:24px 4px 0;">
<p style="${p}font-size:12px;line-height:18px;color:${T.muted};">You received this email because this address was used on Verba. Verba never asks for your password by email.</p>
</td></tr>
</table>
</td></tr>
</table>
</div>
</body>
</html>`;
}
