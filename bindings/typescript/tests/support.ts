import { readFileSync } from "node:fs";
import { type Claims, Refused, type Settings } from "../src/index.ts";

interface TokenCase {
  name: string;
  policy: string;
  token: string;
  accept: boolean;
  why: string;
  claims?: Claims;
  reason?: string;
}

interface KeySetCase {
  name: string;
  jwks: string;
  accept: boolean;
  why: string;
  kids?: string[];
  reason?: string;
}

const read = (name: string) =>
  readFileSync(new URL(`../../../vectors/${name}`, import.meta.url), "utf8");

export const JWKS = read("jwks.json");
export const TOKENS: {
  contract_version: number;
  now: number;
  policies: Record<string, Settings>;
  tokens: TokenCase[];
} = JSON.parse(read("tokens.json"));
export const KEY_SETS: {
  contract_version: number;
  key_sets: KeySetCase[];
  replacements: { name: string; current: string; next: string; accept: boolean; why: string }[];
} = JSON.parse(read("jwks-cases.json"));
export const SETTINGS: Settings = {
  issuer: "https://issuer.example.test",
  audience: "https://api.example.test",
  allowed_principal_kinds: ["interactive", "service"],
};

/** Runs with the clock stopped at this second. */
export async function at<T>(seconds: number, run: () => Promise<T>): Promise<T> {
  const { now } = Date;
  Date.now = () => seconds * 1000;
  try {
    return await run();
  } finally {
    Date.now = now;
  }
}

export async function reasonOf(answer: Promise<unknown>): Promise<string | undefined> {
  try {
    await answer;
    return undefined;
  } catch (error) {
    if (error instanceof Refused) return error.reason;
    throw error;
  }
}
