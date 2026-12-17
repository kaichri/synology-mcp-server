/** Provider configuration, validation and request normalization. */
import { isIP } from "node:net";
import { lstat, readFile } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { CkMcpError } from "./errors.js";

export const PLUGIN_ID = "ck-mcp-search";
export const PROVIDER_ID = "ck-mcp";
export const CREDENTIAL_PATH = `plugins.entries.${PLUGIN_ID}.config.webSearch.apiKey`;
export const SCOPED_CREDENTIAL_KEY = "ckMcp";
export const DEFAULT_COUNT = 5;
export const MAX_COUNT = 10;
export const MAX_QUERY_CHARS = 4096;
// CK MCP's Exa auto fallback can legitimately spend ~25s on Direct plus
// another request on Remote, so the adapter must not cut it off at 30s.
export const DEFAULT_TIMEOUT_SECONDS = 60;
export const MAX_TIMEOUT_SECONDS = 120;

function record(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : undefined;
}

export function pluginWebSearchConfig(config) {
  return record(record(record(record(config?.plugins)?.entries)?.[PLUGIN_ID])?.config)?.webSearch;
}

export function resolveCredential(config, env = process.env) {
  const configured = pluginWebSearchConfig(config)?.apiKey;
  if (typeof configured === "string" && configured.trim()) {
    const value = configured.trim();
    if (/^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(value)) {
      return { kind: "unresolved" };
    }
    if (value.startsWith("file:")) {
      return { kind: "file", path: value.slice(5).trim() };
    }
    return { kind: "literal", value };
  }
  if (configured !== undefined && configured !== null) {
    if (typeof configured === "object" && !Array.isArray(configured)) {
      if (configured.source === "env" && typeof configured.id === "string" && configured.id) {
        const value = env[configured.id];
        return typeof value === "string" && value.trim()
          ? { kind: "literal", value: value.trim() }
          : { kind: "unresolved" };
      }
      return { kind: "unsupported_ref" };
    }
    // An explicitly configured but unusable value must never fall back to an
    // unrelated ambient token from the Gateway environment.
    return { kind: "unresolved" };
  }
  const fromEnv = env.CK_MCP_SEARCH_TOKEN;
  return typeof fromEnv === "string" && fromEnv.trim()
    ? { kind: "literal", value: fromEnv.trim() }
    : undefined;
}

export function resolveToken(config, env = process.env) {
  const credential = resolveCredential(config, env);
  return credential?.kind === "literal" ? credential.value : undefined;
}

/**
 * Reads the token from the CK MCP job-configs mount on every request so a
 * rotated token file is picked up without rewriting OpenClaw configuration.
 * Only an operator-configured absolute path is accepted; symlinks and files
 * over 4096 bytes are refused.
 */
export async function resolveTokenForRequest(config, env = process.env) {
  const credential = resolveCredential(config, env);
  if (!credential) {
    return undefined;
  }
  if (credential.kind === "literal") {
    return credential.value;
  }
  if (credential.kind === "unresolved") {
    throw new CkMcpError(
      "missing_config",
      "The configured CK MCP search credential could not be resolved. Check apiKey, the referenced env var, or the token file.",
    );
  }
  if (credential.kind === "unsupported_ref") {
    throw new CkMcpError(
      "invalid_config",
      "CK MCP search apiKey supports a literal, an env SecretRef, or file:<absolute path>.",
    );
  }
  const { path } = credential;
  if (!isAbsolute(path) || /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(path)) {
    throw new CkMcpError(
      "invalid_config",
      "CK MCP search token file must be an absolute path without parent segments.",
    );
  }
  let info;
  try {
    info = await lstat(path);
  } catch {
    throw new CkMcpError(
      "missing_config",
      "CK MCP search token file is not available. Check that CK MCP provisioned it and that the path is readable.",
    );
  }
  if (info.isSymbolicLink() || !info.isFile() || info.size > 4096) {
    throw new CkMcpError(
      "invalid_config",
      "CK MCP search token file must be a regular file of at most 4096 bytes.",
    );
  }
  let value;
  try {
    value = (await readFile(path, "utf8")).trim();
  } catch {
    throw new CkMcpError("missing_config", "CK MCP search token file could not be read.");
  }
  if (!/^[\x21-\x7e]{32,4096}$/.test(value)) {
    throw new CkMcpError(
      "invalid_config",
      "CK MCP search token file does not contain a valid 32+ character token.",
    );
  }
  return value;
}

function privateIpv4(hostname) {
  if (isIP(hostname) !== 4) {
    return false;
  }
  const octets = hostname.split(".").map((part) => Number(part));
  if (octets.length !== 4 || octets.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) {
    return false;
  }
  return (
    octets[0] === 10 ||
    (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) ||
    (octets[0] === 192 && octets[1] === 168) ||
    octets[0] === 127
  );
}

/**
 * The token is sent to this URL. Plain HTTP is allowed only for loopback or
 * RFC1918 LAN addresses; public endpoints must use HTTPS, and redirects are
 * forbidden by the client so credentials cannot be forwarded to another host.
 */
export function validateEndpoint(raw) {
  if (typeof raw !== "string" || !raw.trim()) {
    throw new CkMcpError(
      "missing_config",
      "CK MCP web_search endpoint is not configured (expected /openclaw/mcp on the private NAS/LAN listener).",
    );
  }
  let url;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new CkMcpError("invalid_config", "CK MCP web_search endpoint is not a valid URL.");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new CkMcpError("invalid_config", "CK MCP web_search endpoint must use http:// or https://.");
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new CkMcpError(
      "invalid_config",
      "CK MCP web_search endpoint must not contain credentials, query parameters or a fragment.",
    );
  }
  if (url.pathname !== "/openclaw/mcp") {
    throw new CkMcpError(
      "invalid_config",
      "CK MCP web_search endpoint path must be exactly /openclaw/mcp.",
    );
  }
  const host = url.hostname.toLowerCase();
  if (url.protocol === "http:") {
    const allowed = host === "localhost" || host === "[::1]" || host === "::1" || privateIpv4(host);
    if (!allowed) {
      throw new CkMcpError(
        "invalid_config",
        "Plain HTTP CK MCP endpoints are limited to loopback or private LAN addresses; use HTTPS otherwise.",
      );
    }
  }
  return url.href;
}

function boundedTimeoutSeconds(value) {
  return Number.isInteger(value) && value >= 1 && value <= MAX_TIMEOUT_SECONDS ? value : undefined;
}

export function resolveTimeoutMs(config, searchConfig) {
  const pluginSeconds = boundedTimeoutSeconds(pluginWebSearchConfig(config)?.timeoutSeconds);
  const globalSeconds = boundedTimeoutSeconds(record(searchConfig)?.timeoutSeconds);
  return (pluginSeconds ?? globalSeconds ?? DEFAULT_TIMEOUT_SECONDS) * 1000;
}

export function resolveQuery(args) {
  const query = typeof args?.query === "string" ? args.query.trim() : "";
  if (!query || query.length > MAX_QUERY_CHARS) {
    throw new CkMcpError(
      "invalid_query",
      `query must be a non-empty string of at most ${MAX_QUERY_CHARS} characters.`,
    );
  }
  return query;
}

export function resolveCount(args, searchConfig) {
  const candidate = args?.count ?? record(searchConfig)?.maxResults ?? DEFAULT_COUNT;
  if (!Number.isInteger(candidate) || candidate < 1 || candidate > MAX_COUNT) {
    throw new CkMcpError(
      "invalid_count",
      `count must be an integer from 1 to ${MAX_COUNT}.`,
    );
  }
  return candidate;
}
