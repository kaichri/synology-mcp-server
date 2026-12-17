/**
 * Strict mapping from CK MCP's structured web_search envelope to OpenClaw's
 * provider result shape. No result is synthesized; invalid rows are skipped.
 */
import { CkMcpError } from "./errors.js";

export const PROVIDER_ID = "ck-mcp";
export const MAX_RESULTS = 10;
export const MAX_SNIPPET_CHARS = 2000;
export const MAX_TITLE_CHARS = 500;
export const MAX_URL_CHARS = 2048;

const PUBLISHED_RE = /^\d{4}-\d{2}-\d{2}(?:[T ][\d:.+Z-]{0,20})?$/u;

function cleanString(value, maxChars) {
  if (typeof value !== "string") {
    return "";
  }
  const normalized = value.replace(/\u0000/g, "").trim();
  return normalized.length > maxChars ? normalized.slice(0, maxChars) : normalized;
}

function httpUrl(value) {
  if (typeof value !== "string" || value.length > MAX_URL_CHARS) {
    return undefined;
  }
  try {
    const url = new URL(value);
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return undefined;
    }
    return url.href.length <= MAX_URL_CHARS ? url.href : undefined;
  } catch {
    return undefined;
  }
}

function publishedValue(value) {
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  if (!trimmed) {
    return undefined;
  }
  if (PUBLISHED_RE.test(trimmed)) {
    return trimmed;
  }
  const parsed = Date.parse(trimmed);
  if (!Number.isFinite(parsed)) {
    return undefined;
  }
  const iso = new Date(parsed).toISOString();
  return PUBLISHED_RE.test(iso) ? iso : undefined;
}

function siteName(url) {
  try {
    return new URL(url).hostname.replace(/^www\./i, "") || undefined;
  } catch {
    return undefined;
  }
}

export function safeUpstreamError(error) {
  if (typeof error === "string") {
    return cleanString(error, 160) || "provider_error";
  }
  if (error && typeof error === "object") {
    const code = cleanString(error.code, 80);
    const reason = cleanString(error.reason, 120);
    if (code && reason) {
      return `${code}: ${reason}`;
    }
    return code || reason || "provider_error";
  }
  return "provider_error";
}

/**
 * A provider-declared error wins over rows, matching OpenClaw's output contract.
 * Returns null when the payload is a usable result envelope.
 */
export function payloadError(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return "malformed_response";
  }
  if (Object.hasOwn(payload, "error")) {
    return safeUpstreamError(payload.error);
  }
  if (!Array.isArray(payload.results)) {
    return "malformed_response";
  }
  return null;
}

/**
 * Verifies that CK MCP acknowledged every requested filter. Older CK MCP
 * servers silently ignore unknown tool arguments, so a missing echo must be
 * treated as an error rather than a successful unfiltered search.
 */
export function filterEchoMissing(payload, filters) {
  if (!filters || typeof filters !== "object" || Array.isArray(filters)) {
    return false;
  }
  const requested = Boolean(
    filters.freshness ||
      filters.date_after ||
      filters.date_before ||
      (Array.isArray(filters.domain_filter) && filters.domain_filter.length > 0),
  );
  if (!requested) {
    return false;
  }
  const echo =
    payload && typeof payload === "object" && !Array.isArray(payload)
      ? payload.filters
      : undefined;
  if (!echo || typeof echo !== "object" || Array.isArray(echo)) {
    return true;
  }
  if (
    filters.freshness &&
    String(echo.freshness ?? "").toLowerCase() !== filters.freshness.toLowerCase()
  ) {
    return true;
  }
  if (filters.date_after && echo.date_after !== filters.date_after) {
    return true;
  }
  if (filters.date_before && echo.date_before !== filters.date_before) {
    return true;
  }
  if (Array.isArray(filters.domain_filter) && filters.domain_filter.length > 0) {
    const expected = [...new Set(filters.domain_filter.map((value) => value.trim()))];
    if (!Array.isArray(echo.domain_filter)) {
      return true;
    }
    const echoed = echo.domain_filter
      .filter((value) => typeof value === "string")
      .map((value) => value.trim());
    if (
      echoed.length !== expected.length ||
      !expected.every((value) => echoed.includes(value))
    ) {
      return true;
    }
  }
  return false;
}

export function mapSearchResults(payload, query, tookMs, filters = {}) {
  const error = payloadError(payload);
  if (error) {
    throw new CkMcpError(
      "provider_error",
      `CK MCP web_search provider error: ${error}`,
    );
  }
  if (filterEchoMissing(payload, filters)) {
    throw new CkMcpError(
      "filters_not_applied",
      "CK MCP did not confirm the requested search filters. Deploy CK MCP before the plugin; filters are never silently ignored.",
    );
  }
  const seen = new Set();
  const results = [];
  for (const entry of payload.results) {
    if (results.length >= MAX_RESULTS) {
      break;
    }
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      continue;
    }
    const url = httpUrl(entry.url);
    if (!url || seen.has(url)) {
      continue;
    }
    seen.add(url);
    const rawSnippet =
      typeof entry.text === "string"
        ? entry.text
        : typeof entry.snippet === "string"
          ? entry.snippet
          : typeof entry.description === "string"
            ? entry.description
            : "";
    const result = {
      title: cleanString(entry.title, MAX_TITLE_CHARS),
      url,
    };
    const snippet = cleanString(rawSnippet, MAX_SNIPPET_CHARS);
    if (snippet) {
      result.snippet = snippet;
    }
    const published = publishedValue(entry.published_at ?? entry.published);
    if (published) {
      result.published = published;
    }
    const derivedSite = cleanString(entry.siteName, 200) || siteName(url);
    if (derivedSite) {
      result.siteName = derivedSite;
    }
    results.push(result);
  }
  if (results.length === 0) {
    throw new CkMcpError(
      "no_results",
      "CK MCP web_search returned no usable sources.",
    );
  }
  return {
    kind: "results",
    provider: PROVIDER_ID,
    query,
    count: results.length,
    tookMs,
    results,
    externalContent: {
      untrusted: true,
      source: "web_search",
      wrapped: true,
      provider: PROVIDER_ID,
    },
  };
}
