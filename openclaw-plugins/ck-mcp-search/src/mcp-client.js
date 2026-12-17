/**
 * Minimal MCP Streamable HTTP client for CK MCP's dedicated search endpoint.
 *
 * It performs only initialize -> notifications/initialized -> tools/call, keeps
 * every response bounded, retries only transient transport/HTTP failures and
 * never logs or returns the bearer token.
 */
import { CkMcpError } from "./errors.js";
import { abortError, createLimiter } from "./limits.js";

export const MCP_PROTOCOL_VERSION = "2025-11-25";
export const DEFAULT_TIMEOUT_MS = 60_000;
export const DEFAULT_MAX_ATTEMPTS = 2;
export const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
export const MAX_CONCURRENCY = 4;

const maxRetryDelayMs = 5000;
const limiter = createLimiter(MAX_CONCURRENCY);

export function redactToken(text, token) {
  let output = String(text ?? "");
  if (typeof token === "string" && token.length > 0) {
    output = output.split(token).join("[REDACTED]");
  }
  return output;
}

export function sanitizeText(text, token, limit = 300) {
  const cleaned = redactToken(text, token)
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned.length > limit ? `${cleaned.slice(0, limit)}…` : cleaned;
}

function retryAfterMs(response) {
  const raw = response.headers.get("retry-after");
  if (!raw) {
    return 0;
  }
  const seconds = Number(raw.trim());
  if (Number.isFinite(seconds) && seconds >= 0) {
    return Math.min(maxRetryDelayMs, Math.ceil(seconds * 1000));
  }
  const date = Date.parse(raw);
  if (Number.isFinite(date)) {
    return Math.min(maxRetryDelayMs, Math.max(0, date - Date.now()));
  }
  return 0;
}

function httpError(response) {
  const status = response.status;
  const retryAfter = retryAfterMs(response);
  if (status === 401 || status === 403) {
    return new CkMcpError(
      "auth_failed",
      "CK MCP rejected the OpenClaw search client token. Check the ck-mcp-search credential and CK MCP configuration.",
    );
  }
  if (status === 404) {
    return new CkMcpError(
      "endpoint_not_found",
      "CK MCP search endpoint was not found. Check the configured /openclaw/mcp URL.",
    );
  }
  if (status === 421) {
    return new CkMcpError(
      "host_rejected",
      "CK MCP rejected the request Host header. Check that baseUrl uses the configured LAN host and port.",
    );
  }
  if (status === 429) {
    return new CkMcpError(
      "rate_limited",
      "CK MCP search endpoint is rate limiting requests.",
      { retryable: true, retryAfterMs: retryAfter },
    );
  }
  if (status === 408 || status === 500 || status === 502 || status === 503 || status === 504) {
    return new CkMcpError(
      "server_error",
      `CK MCP search endpoint returned HTTP ${status}.`,
      { retryable: true, retryAfterMs: retryAfter },
    );
  }
  return new CkMcpError(
    "http_error",
    `CK MCP search endpoint returned HTTP ${status}.`,
  );
}

async function discardResponse(response) {
  try {
    await response.body?.cancel?.();
  } catch {
    // A response that cannot be cancelled is already being retired.
  }
}

async function readBoundedText(response, maxBytes) {
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    await discardResponse(response);
    throw new CkMcpError(
      "response_too_large",
      `CK MCP search response exceeded ${maxBytes} bytes.`,
    );
  }
  if (!response.body) {
    const buffer = Buffer.from(await response.arrayBuffer());
    if (buffer.byteLength > maxBytes) {
      throw new CkMcpError(
        "response_too_large",
        `CK MCP search response exceeded ${maxBytes} bytes.`,
      );
    }
    return buffer.toString("utf8");
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new CkMcpError(
          "response_too_large",
          `CK MCP search response exceeded ${maxBytes} bytes.`,
        );
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock?.();
  }
  return Buffer.concat(chunks).toString("utf8");
}

function parseMessages(text, contentType) {
  const trimmed = text.trim();
  if (!trimmed) {
    return [];
  }
  const looksJson =
    (contentType ?? "").toLowerCase().includes("application/json") ||
    trimmed.startsWith("{") ||
    trimmed.startsWith("[");
  if (looksJson) {
    try {
      const parsed = JSON.parse(trimmed);
      return Array.isArray(parsed) ? parsed : [parsed];
    } catch {
      throw new CkMcpError(
        "malformed_response",
        "CK MCP search response was not valid JSON.",
      );
    }
  }
  const messages = [];
  let data = [];
  const flush = () => {
    if (!data.length) {
      return;
    }
    const payload = data.join("\n");
    data = [];
    if (payload.trim() === "[DONE]") {
      return;
    }
    try {
      const parsed = JSON.parse(payload);
      if (Array.isArray(parsed)) {
        messages.push(...parsed);
      } else {
        messages.push(parsed);
      }
    } catch {
      throw new CkMcpError(
        "malformed_response",
        "CK MCP search event stream contained an invalid JSON event.",
      );
    }
  };
  for (const line of text.split(/\r?\n/)) {
    if (line === "") {
      flush();
    } else if (line.startsWith("data:")) {
      data.push(line.slice(5).trimStart());
    }
  }
  flush();
  return messages;
}

function findResponse(messages, id) {
  return messages.find(
    (message) =>
      message &&
      typeof message === "object" &&
      message.id === id &&
      (Object.hasOwn(message, "result") || Object.hasOwn(message, "error")),
  );
}

function toolText(result) {
  const content = Array.isArray(result?.content) ? result.content : [];
  return content
    .filter((part) => part && part.type === "text" && typeof part.text === "string")
    .map((part) => part.text)
    .join("\n");
}

function authorityCheck(assertCurrent) {
  if (typeof assertCurrent !== "function") {
    return;
  }
  try {
    assertCurrent();
  } catch (error) {
    const wrapped = new CkMcpError(
      "authority_revoked",
      "The search request is no longer authorized.",
    );
    wrapped.cause = error;
    throw wrapped;
  }
}

async function performSearch({
  endpoint,
  token,
  query,
  count,
  filters,
  callerSignal,
  timeoutMs,
  maxResponseBytes,
  fetchImpl,
  assertCurrent,
}) {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  const signal = callerSignal
    ? AbortSignal.any([callerSignal, timeoutSignal])
    : timeoutSignal;
  const baseHeaders = {
    Accept: "application/json, text/event-stream",
    "Content-Type": "application/json",
    Authorization: `Bearer ${token}`,
    "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
  };
  let sessionId;

  async function request(method, body, extraHeaders = {}) {
    authorityCheck(assertCurrent);
    try {
      return await fetchImpl(endpoint, {
        method,
        headers: { ...baseHeaders, ...extraHeaders },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        signal,
        redirect: "error",
      });
    } catch (error) {
      if (callerSignal?.aborted) {
        throw abortError(callerSignal);
      }
      if (timeoutSignal.aborted) {
        throw new CkMcpError(
          "timeout",
          `CK MCP search timed out after ${Math.ceil(timeoutMs / 1000)}s.`,
          { retryable: false },
        );
      }
      throw new CkMcpError(
        "network_error",
        "CK MCP search service is unreachable.",
        { retryable: true },
      );
    }
  }

  try {
    const initializeResponse = await request("POST", {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: { name: "openclaw-ck-mcp-search", version: "0.2.0" },
      },
    });
    if (!initializeResponse.ok) {
      const error = httpError(initializeResponse);
      await discardResponse(initializeResponse);
      throw error;
    }
    const session = initializeResponse.headers.get("mcp-session-id");
    const initializeText = await readBoundedText(initializeResponse, maxResponseBytes);
    if (!session || !/^[\x21-\x7e]{1,512}$/.test(session)) {
      throw new CkMcpError(
        "malformed_response",
        "CK MCP initialize response did not include a valid session identifier.",
      );
    }
    sessionId = session;
    const initializeMessage = findResponse(
      parseMessages(initializeText, initializeResponse.headers.get("content-type")),
      1,
    );
    if (!initializeMessage || initializeMessage.error || !initializeMessage.result) {
      throw new CkMcpError(
        "malformed_response",
        "CK MCP initialize returned an invalid response.",
      );
    }

    const sessionHeaders = { "Mcp-Session-Id": sessionId };
    const initializedResponse = await request(
      "POST",
      { jsonrpc: "2.0", method: "notifications/initialized" },
      sessionHeaders,
    );
    if (initializedResponse.status !== 202 && !initializedResponse.ok) {
      const error = httpError(initializedResponse);
      await discardResponse(initializedResponse);
      throw error;
    }
    await discardResponse(initializedResponse);

    const callResponse = await request(
      "POST",
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "web_search",
          arguments: { query, num_results: count, structured: true, ...filters },
        },
      },
      sessionHeaders,
    );
    if (!callResponse.ok) {
      const error = httpError(callResponse);
      await discardResponse(callResponse);
      throw error;
    }
    const callText = await readBoundedText(callResponse, maxResponseBytes);
    const callMessage = findResponse(
      parseMessages(callText, callResponse.headers.get("content-type")),
      2,
    );
    if (callMessage?.error) {
      throw new CkMcpError(
        "rpc_error",
        "CK MCP web_search returned a JSON-RPC error.",
      );
    }
    if (!callMessage || !callMessage.result) {
      throw new CkMcpError(
        "malformed_response",
        "CK MCP tools/call returned an invalid response.",
      );
    }
    if (callMessage.result.isError === true) {
      const detail = sanitizeText(toolText(callMessage.result), token);
      throw new CkMcpError(
        "tool_error",
        `CK MCP web_search failed${detail ? `: ${detail}` : "."}`,
      );
    }
    const text = toolText(callMessage.result);
    if (!text.trim()) {
      throw new CkMcpError(
        "malformed_response",
        "CK MCP web_search returned an empty tool result.",
      );
    }
    let payload;
    try {
      payload = JSON.parse(text);
    } catch {
      throw new CkMcpError(
        "malformed_response",
        "CK MCP web_search returned non-JSON structured output. Update CK MCP or check the endpoint.",
      );
    }
    return payload;
  } catch (error) {
    if (callerSignal?.aborted) {
      throw abortError(callerSignal);
    }
    if (error instanceof CkMcpError) {
      error.message = redactToken(error.message, token);
      throw error;
    }
    if (timeoutSignal.aborted) {
      throw new CkMcpError(
        "timeout",
        `CK MCP search timed out after ${Math.ceil(timeoutMs / 1000)}s.`,
        { retryable: false },
      );
    }
    throw new CkMcpError("internal_error", "CK MCP search failed unexpectedly.");
  } finally {
    if (sessionId && !callerSignal?.aborted) {
      try {
        await fetchImpl(endpoint, {
          method: "DELETE",
          headers: {
            ...baseHeaders,
            "Mcp-Session-Id": sessionId,
          },
          signal: AbortSignal.timeout(1000),
          redirect: "error",
        });
      } catch {
        // Session close is best-effort; the search result is already decided.
      }
    }
  }
}

function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortError(signal));
      return;
    }
    const timer = setTimeout(() => {
      cleanup();
      resolve();
    }, ms);
    const onAbort = () => {
      cleanup();
      reject(abortError(signal));
    };
    const cleanup = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/**
 * Executes one structured CK MCP web_search with bounded retries and mapping
 * left to the caller.
 */
export async function searchViaCkMcp(options) {
  const {
    endpoint,
    token,
    query,
    count,
    filters = {},
    callerSignal,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxAttempts = DEFAULT_MAX_ATTEMPTS,
    maxResponseBytes = MAX_RESPONSE_BYTES,
    fetchImpl = globalThis.fetch,
    limiterImpl = limiter,
    random = Math.random,
    assertCurrent,
  } = options;
  if (typeof endpoint !== "string" || !endpoint) {
    throw new CkMcpError("missing_config", "CK MCP web_search endpoint is not configured.");
  }
  if (typeof token !== "string" || !token) {
    throw new CkMcpError("missing_config", "CK MCP search client token is not configured.");
  }
  if (typeof query !== "string" || !query.trim() || query.length > 4096) {
    throw new CkMcpError("invalid_query", "query must be a non-empty string of at most 4096 characters.");
  }
  if (!Number.isInteger(count) || count < 1 || count > 10) {
    throw new CkMcpError("invalid_count", "count must be an integer from 1 to 10.");
  }
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1000 || timeoutMs > 120_000) {
    throw new CkMcpError("invalid_config", "timeoutSeconds must be between 1 and 120.");
  }
  if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 3) {
    throw new CkMcpError("invalid_config", "maxAttempts must be between 1 and 3.");
  }
  if (typeof fetchImpl !== "function") {
    throw new CkMcpError("internal_error", "No fetch implementation is available.");
  }

  let lastError;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    try {
      return await limiterImpl.run(
        () =>
          performSearch({
            endpoint,
            token,
            query,
            count,
            filters,
            callerSignal,
            timeoutMs,
            maxResponseBytes,
            fetchImpl,
            assertCurrent,
          }),
        callerSignal,
      );
    } catch (error) {
      if (callerSignal?.aborted) {
        throw abortError(callerSignal);
      }
      const normalized =
        error instanceof CkMcpError
          ? error
          : new CkMcpError("internal_error", "CK MCP search failed unexpectedly.");
      normalized.message = redactToken(normalized.message, token);
      lastError = normalized;
      if (normalized.code === "authority_revoked" || !normalized.retryable) {
        throw normalized;
      }
      if (attempt + 1 >= maxAttempts) {
        throw normalized;
      }
      const exponential = Math.min(2000, 250 * 2 ** attempt);
      const jitter = Math.floor(random() * 200);
      const delay = Math.min(
        maxRetryDelayMs,
        Math.max(exponential + jitter, normalized.retryAfterMs),
      );
      await sleep(delay, callerSignal);
    }
  }
  throw lastError ?? new CkMcpError("internal_error", "CK MCP search failed unexpectedly.");
}
