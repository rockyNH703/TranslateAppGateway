import type { LanguageInfo, Voice } from "../contract/api.ts";
import type { Config } from "./config.ts";
import type { Upstream } from "./upstream.ts";

const TTL_MS = 10 * 60_000;
/** Background refresh period: half the TTL, so one failed refresh still leaves a valid entry until the next try. */
export const CATALOG_REFRESH_MS = TTL_MS / 2;

/** App codes ("pt-BR", "zh-Hans", "en-US") map to the provider's base code ("pt", "zh", "en"). */
export function normalizeCode(code: string): string {
  return code.trim().toLowerCase().split(/[-_]/)[0];
}

type Row = Record<string, unknown>;
const rows = (data: unknown): Row[] =>
  data && typeof data === "object" && Array.isArray((data as { data?: unknown }).data) ? ((data as { data: Row[] }).data) : [];
const str = (v: unknown): string | null => (typeof v === "string" && v ? v : null);
/** Voice ids travel back in the X-Voice header: a provider value with CR/LF or non-ASCII would make writeHead throw. */
const isVoiceId = (v: unknown): v is string => typeof v === "string" && /^[\w.-]{1,40}$/.test(v);

export interface Catalog {
  languages(): Promise<LanguageInfo[]>;
  voices(): Promise<Voice[]>;
  language(code: string): Promise<LanguageInfo | undefined>;
  /** Reloads both lists in the background; a list is replaced only when its load succeeds (requests never wait). */
  refresh(): Promise<void>;
}

/** Merges the three providers' language lists into one, cached for ten minutes (a failed load is not cached). */
export function createCatalog(config: Config, upstream: Upstream): Catalog {
  let languagesCache: { at: number; value: Promise<LanguageInfo[]> } | null = null;
  let voicesCache: { at: number; value: Promise<Voice[]> } | null = null;

  async function loadLanguages(): Promise<LanguageInfo[]> {
    const [ai, asr, tts] = await Promise.all([
      upstream.json(`${config.upstream.ai}/v1/languages`),
      upstream.json(`${config.upstream.asrHttp}/v1/languages`),
      upstream.json(`${config.upstream.tts}/v1/languages`),
    ]);
    const byCode = new Map<string, LanguageInfo>();
    const entry = (code: string, name: string) => {
      const existing = byCode.get(code);
      if (existing) return existing;
      const created: LanguageInfo = { code, name, translate: false, asr: null, tts: null };
      byCode.set(code, created);
      return created;
    };
    for (const row of rows(ai)) {
      const code = str(row.code);
      if (code) entry(code, str(row.name) ?? code).translate = true;
    }
    for (const row of rows(asr)) {
      const code = str(row.code);
      const locale = str(row.locale);
      if (code && locale) entry(code, str(row.name) ?? code).asr = { locale, auto_detect: row.auto_detect === true };
    }
    for (const row of rows(tts)) {
      const code = str(row.code);
      if (!code) continue;
      const voices = Array.isArray(row.voices) ? row.voices.filter(isVoiceId) : [];
      const fallback = isVoiceId(row.default_voice) ? row.default_voice : null;
      // No voice at all (zh, ar, ru, ko, it, nl, vi since the provider withdrew its "design" voice, 2026-12-09): the
      // language has no text-to-speech, so clients must not offer it.
      if (voices.length === 0 && !fallback) {
        entry(code, str(row.name) ?? code);
        continue;
      }
      entry(code, str(row.name) ?? code).tts = { default_voice: fallback, voices };
    }
    return [...byCode.values()];
  }

  async function loadVoices(): Promise<Voice[]> {
    const data = (await upstream.json(`${config.upstream.tts}/voices`)) as { voices?: Row[] };
    return (data.voices ?? []).flatMap((v): Voice[] => {
      const id = str(v.id);
      if (!id) return [];
      const list = (value: unknown) => (Array.isArray(value) ? value.filter((x): x is string => typeof x === "string") : []);
      return [
        {
          id,
          name: str(v.name) ?? id,
          gender: str(v.gender),
          languages: list(v.languages),
          default_for: list(v.default_for),
          engine: str(v.engine) ?? "unknown",
          instructions: v.instructions === true,
        },
      ];
    });
  }

  function cached<T>(get: () => { at: number; value: Promise<T> } | null, set: (c: { at: number; value: Promise<T> } | null) => void, load: () => Promise<T>) {
    const hit = get();
    if (hit && Date.now() - hit.at < TTL_MS) return hit.value;
    const value = load();
    set({ at: Date.now(), value });
    value.catch(() => set(null));
    return value;
  }

  async function renew<T>(set: (c: { at: number; value: Promise<T> }) => void, load: () => Promise<T>): Promise<void> {
    const value = await load();
    set({ at: Date.now(), value: Promise.resolve(value) });
  }

  const languages = () => cached(() => languagesCache, (c) => (languagesCache = c), loadLanguages);
  return {
    languages,
    voices: () => cached(() => voicesCache, (c) => (voicesCache = c), loadVoices),
    async refresh() {
      await Promise.all([renew((c) => (languagesCache = c), loadLanguages), renew((c) => (voicesCache = c), loadVoices)]);
    },
    async language(code) {
      const base = normalizeCode(code);
      return (await languages()).find((l) => l.code === base);
    },
  };
}
