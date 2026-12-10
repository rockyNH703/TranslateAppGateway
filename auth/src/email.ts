/** One outgoing account email (verification or password reset). Never contains translation content. */
export interface Email {
  to: string;
  subject: string;
  text: string;
  /** The branded HTML part (emailTemplates.ts); text stays the fallback for clients that show no HTML. */
  html?: string;
}

export interface Mailer {
  send(email: Email): Promise<void>;
}

const OLLASTACK_URL = "https://login.ollastack.com";
const SEND_TIMEOUT_MS = 10_000;
const HOUR_MS = 3_600_000;

/**
 * Sends through the owner's OllaStack Agent Mail API from one mailbox (POST /api/mailboxes/{id}/send). Failures throw
 * without the address, the body or the token in the message.
 */
export function createOllaStackMailer(token: string, mailboxId: string, fetchImpl: typeof fetch = fetch): Mailer {
  const url = `${OLLASTACK_URL}/api/mailboxes/${encodeURIComponent(mailboxId)}/send`;
  return {
    async send({ to, subject, text, html }) {
      const response = await fetchImpl(url, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ to, subject, text, ...(html ? { html } : {}) }),
        signal: AbortSignal.timeout(SEND_TIMEOUT_MS),
        redirect: "error",
      });
      if (!response.ok) throw new Error(`email provider status ${response.status}`);
      const body = (await response.json().catch(() => null)) as { success?: boolean } | null;
      if (body?.success === false) throw new Error("email provider refused the message");
    },
  };
}

/**
 * At most maxPerHour account emails leave the service per rolling hour, whoever asks (no captcha guards the forms; the
 * per-address limits cannot stop many addresses): protects the shared OllaStack sender and its reputation.
 */
export function withHourlyCap(mailer: Mailer, maxPerHour: number, now: () => number = Date.now): Mailer {
  const sentAt: number[] = [];
  return {
    async send(email) {
      const t = now();
      while (sentAt.length && t - sentAt[0] >= HOUR_MS) sentAt.shift();
      if (sentAt.length >= maxPerHour) throw new Error("email hourly cap reached");
      sentAt.push(t);
      await mailer.send(email);
    },
  };
}

const CAPTURE_LIMIT = 50;

/**
 * Staging and tests only (config refuses it in prod): keeps the last messages in memory so an operator or a test can
 * read a verification link through the internal-only outbox listener instead of a real inbox.
 */
export function createCaptureMailer(): Mailer & { outbox: Email[] } {
  const outbox: Email[] = [];
  return {
    outbox,
    async send(email) {
      outbox.push(email);
      if (outbox.length > CAPTURE_LIMIT) outbox.shift();
    },
  };
}
