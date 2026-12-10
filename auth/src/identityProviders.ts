/**
 * Google and Apple sign-in, built from the owner's console credentials (config.ts). Each provider is configured only
 * when all of its settings exist. Web uses the redirect flow (/sign-in/social -> provider -> /callback/<id>); native
 * apps sign in with the ID token from the platform SDK (/sign-in/social with idToken), checked against the listed
 * client ids / bundle ids.
 */
import { SignJWT, importPKCS8 } from "jose";
import type { AuthServiceConfig } from "./config.ts";

/** Apple's client secret is an ES256 JWT signed with the .p8 key; Apple accepts at most 6 months. */
export const APPLE_SECRET_DAYS = 150;

export async function appleClientSecret(apple: NonNullable<AuthServiceConfig["apple"]>, now = Date.now()): Promise<string> {
  const key = await importPKCS8(apple.privateKey, "ES256");
  const iat = Math.floor(now / 1000);
  return new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: apple.keyId })
    .setIssuer(apple.teamId)
    .setSubject(apple.servicesId)
    .setAudience("https://appleid.apple.com")
    .setIssuedAt(iat)
    .setExpirationTime(iat + APPLE_SECRET_DAYS * 86_400)
    .sign(key);
}

export interface Providers {
  google: boolean;
  apple: boolean;
}

/** Better Auth socialProviders for the configured providers. */
export function socialProviders(config: AuthServiceConfig, appleSecret: string | null) {
  return {
    ...(config.google
      ? {
          google: {
            clientId: config.google.clientIds, // web client first; Android/iOS ids accepted for native ID tokens
            clientSecret: config.google.clientSecret,
            prompt: "select_account" as const,
          },
        }
      : {}),
    ...(config.apple && appleSecret
      ? {
          apple: {
            clientId: config.apple.servicesId,
            clientSecret: appleSecret,
            audience: [config.apple.servicesId, ...config.apple.bundleIds],
            ...(config.apple.bundleIds[0] ? { appBundleIdentifier: config.apple.bundleIds[0] } : {}),
          },
        }
      : {}),
  };
}

export const providersOf = (config: AuthServiceConfig, appleSecret: string | null): Providers => ({ google: Boolean(config.google), apple: Boolean(config.apple && appleSecret) });
