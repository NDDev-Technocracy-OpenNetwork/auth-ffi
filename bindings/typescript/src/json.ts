// Strict JSON, rules J1 to J6 and S1 of the contract. JSON.parse alone hides repeated names and
// accepts overflowing numbers such as 1e400 as Infinity.

const MAX_DEPTH = 8;
const TOKEN = /"[^"\\]*(?:\\.[^"\\]*)*"|[{}[\],:]|[^\s{}[\],:"]+|\s+/g;

export type Json = string | number | boolean | null | Json[] | Fields;
export type Fields = Map<string, Json>;

/** Reads one JSON object. Only a token has to be compact and without fractions. */
export function parseObject(data: Uint8Array, compact: boolean): Fields | undefined {
  try {
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(data);
    if (exceedsMaxDepth(text)) return undefined;
    JSON.parse(text); // From here on the grammar is known to be right.
    const tokens = text.match(TOKEN) ?? [];
    if (compact && tokens.some((token) => token.trim() === "")) return undefined;
    const reader = tokens.filter((token) => token.trim() !== "").values();
    const value = readValue(reader, next(reader), 1, compact);
    return value instanceof Map ? value : undefined;
  } catch (error) {
    if (error instanceof SyntaxError || error instanceof TypeError) return undefined;
    throw error;
  }
}

/** Checks nesting depth before calling JSON.parse so deep inputs never overflow the stack. */
function exceedsMaxDepth(text: string): boolean {
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (escaped) {
      escaped = false;
    } else if (inString) {
      if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
    } else if (ch === '"') {
      inString = true;
    } else if (ch === "{" || ch === "[") {
      depth += 1;
      if (depth > MAX_DEPTH) return true;
    } else if (ch === "}" || ch === "]") {
      depth -= 1;
      if (depth < 0) return true;
    }
  }
  return false;
}

function next(reader: Iterator<string>): string {
  return reader.next().value ?? "";
}

function readValue(reader: Iterator<string>, token: string, depth: number, compact: boolean): Json {
  if ((token === "{" || token === "[") && depth > MAX_DEPTH) throw new SyntaxError("too deep");
  if (token === "{") {
    const fields: Fields = new Map();
    for (let name = next(reader); name !== "}"; name = next(reader)) {
      if (name === ",") continue;
      const key = readString(name, compact);
      if (fields.has(key)) throw new SyntaxError("repeated name");
      next(reader); // The colon.
      fields.set(key, readValue(reader, next(reader), depth + 1, compact));
    }
    return fields;
  }
  if (token === "[") {
    const items: Json[] = [];
    for (let item = next(reader); item !== "]"; item = next(reader)) {
      if (item !== ",") items.push(readValue(reader, item, depth + 1, compact));
    }
    return items;
  }
  if (token.startsWith('"')) return readString(token, compact);
  if (token === "true" || token === "false") return token === "true";
  return token === "null" ? null : readNumber(token, compact);
}

function readString(token: string, compact: boolean): string {
  const text: string = JSON.parse(token);
  if (!text.isWellFormed()) throw new SyntaxError("half of a surrogate pair");
  if (compact && JSON.stringify(text) !== token) throw new SyntaxError("needless escape");
  return text;
}

/**
 * An integer in its only usual form. In a key set finite non-integers are allowed in unknown
 * fields (and ignored), while overflowing or non-finite numbers are refused everywhere.
 */
function readNumber(token: string, compact: boolean): number {
  const number = Number(token);
  if (Number.isSafeInteger(number) && String(number) === token) return number;
  if (compact || !Number.isFinite(number)) throw new SyntaxError("not an integer or too large");
  return Number.NaN;
}
