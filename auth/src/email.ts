/** One outgoing account email (verification or password reset). Never contains translation content. */
export interface Email {
  to: string;
  subject: string;
  text: string;
}

export interface Mailer {
  send(email: Email): Promise<void>;
}

const RESEND_URL = "https://api.resend.com/emails";
const SEND_TIMEOUT_MS = 10_000;

/** Sends through Resend's HTTP API. Failures throw without the address or body in the message. */
export function createResendMailer(apiKey: string, from: string, fetchImpl: typeof fetch = fetch): Mailer {
  return {
    async send({ to, subject, text }) {
      const response = await fetchImpl(RESEND_URL, {
        method: "POST",
        headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" },
        body: JSON.stringify({ from, to: [to], subject, text }),
        signal: AbortSignal.timeout(SEND_TIMEOUT_MS),
        redirect: "error",
      });
      if (!response.ok) throw new Error(`email provider status ${response.status}`);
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
