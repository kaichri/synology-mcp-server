import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import plugin from "../index.js";
import {
  createCkMcpSearchProvider,
} from "../src/provider.js";
import {
  filterEchoMissing,
  MAX_RESULTS,
  mapSearchResults,
  payloadError,
} from "../src/mapping.js";
import {
  searchViaCkMcp,
} from "../src/mcp-client.js";
import {
  resolveCount,
  resolveCredential,
  resolveQuery,
  resolveTimeoutMs,
  resolveToken,
  validateEndpoint,
} from "../src/config.js";
import { startMockMcp } from "./mock-mcp.mjs";

const TOKEN = "search-client-token-" + "x".repeat(32);
const BASE_CONFIG = {
  plugins: {
    entries: {
      "ck-mcp-search": {
        enabled: true,
        config: {
          webSearch: {
            apiKey: TOKEN,
          },
        },
      },
    },
  },
};

function contextFor(url, extra = {}) {
  const config = {
    plugins: {
      entries: {
        "ck-mcp-search": {
          enabled: true,
          config: {
            webSearch: {
              apiKey: TOKEN,
              baseUrl: url,
              ...extra,
            },
          },
        },
      },
    },
  };
  return {
    config,
    searchConfig: { maxResults: 5, timeoutSeconds: 30 },
  };
}

function providerTool(ctx) {
  return createCkMcpSearchProvider().createTool(ctx);
}

test("plugin entry registers the native ck-mcp web_search provider", () => {
  let provider;
  plugin.register({
    registerWebSearchProvider(entry) {
      provider = entry;
    },
  });
  assert.equal(plugin.id, "ck-mcp-search");
  assert.equal(provider.id, "ck-mcp");
  assert.equal(provider.requiresCredential, true);
  assert.equal(provider.configPath[0], "webSearch");
  assert.equal(provider.credentialPath, "plugins.entries.ck-mcp-search.config.webSearch.apiKey");
  assert.equal(typeof provider.createTool, "function");
});

test("request mapping validates query, count, timeout and credential sources", () => {
  assert.equal(resolveQuery({ query: "  current price  " }), "current price");
  assert.throws(() => resolveQuery({}), (error) => error.code === "invalid_query");
  assert.throws(
    () => resolveQuery({ query: "x".repeat(4097) }),
    (error) => error.code === "invalid_query",
  );
  assert.equal(resolveCount({}, { maxResults: 7 }), 7);
  assert.equal(resolveCount({ count: 3 }, { maxResults: 7 }), 3);
  assert.throws(
    () => resolveCount({ count: 11 }, {}),
    (error) => error.code === "invalid_count",
  );
  assert.throws(
    () => resolveCount({ count: 0 }, {}),
    (error) => error.code === "invalid_count",
  );
  assert.equal(resolveTimeoutMs(BASE_CONFIG, { timeoutSeconds: 45 }), 45_000);
  assert.equal(
    resolveTimeoutMs(
      {
        plugins: {
          entries: {
            "ck-mcp-search": {
              config: { webSearch: { timeoutSeconds: 12 } },
            },
          },
        },
      },
      { timeoutSeconds: 45 },
    ),
    12_000,
  );
  assert.equal(resolveToken(BASE_CONFIG, {}), TOKEN);
  assert.equal(resolveToken({}, { CK_MCP_SEARCH_TOKEN: "env-token" }), "env-token");
  assert.equal(
    resolveCredential(
      {
        plugins: {
          entries: {
            "ck-mcp-search": {
              config: { webSearch: { apiKey: "file:/tmp/token-file" } },
            },
          },
        },
      },
      {},
    ).kind,
    "file",
  );
  assert.equal(
    resolveToken(
      {
        plugins: {
          entries: {
            "ck-mcp-search": {
              config: { webSearch: { apiKey: "${CK_MCP_SEARCH_TOKEN}" } },
            },
          },
        },
      },
      { CK_MCP_SEARCH_TOKEN: "ambient-must-not-win" },
    ),
    undefined,
  );
  assert.equal(
    resolveCredential(
      {
        plugins: {
          entries: {
            "ck-mcp-search": {
              config: {
                webSearch: {
                  apiKey: { source: "env", id: "MISSING_SEARCH_TOKEN" },
                },
              },
            },
          },
        },
      },
      { MISSING_SEARCH_TOKEN: "", CK_MCP_SEARCH_TOKEN: "ambient-must-not-win" },
    ).kind,
    "unresolved",
  );
  assert.equal(
    resolveToken(
      {
        plugins: {
          entries: {
            "ck-mcp-search": {
              config: { webSearch: { apiKey: { source: "env", id: "MY_TOKEN" } } },
            },
          },
        },
      },
      { MY_TOKEN: "secret-token" },
    ),
    "secret-token",
  );
});

test("endpoint validation only allows the dedicated path and safe transports", () => {
  assert.equal(
    validateEndpoint("http://10.0.0.10:8000/openclaw/mcp"),
    "http://10.0.0.10:8000/openclaw/mcp",
  );
  assert.equal(
    validateEndpoint("http://127.0.0.1:8000/openclaw/mcp"),
    "http://127.0.0.1:8000/openclaw/mcp",
  );
  assert.equal(
    validateEndpoint("https://search.example.com/openclaw/mcp"),
    "https://search.example.com/openclaw/mcp",
  );
  for (const bad of [
    "http://8.8.8.8:8000/openclaw/mcp",
    "http://user:pass@10.0.0.1:8000/openclaw/mcp",
    "http://10.0.0.1:8000/openclaw/mcp?x=1",
    "http://10.0.0.1:8000/mcp",
    "ftp://10.0.0.1:8000/openclaw/mcp",
    "",
  ]) {
    assert.throws(
      () => validateEndpoint(bad),
      (error) => error.code === "missing_config" || error.code === "invalid_config",
    );
  }
});

test("result mapping preserves sources, snippets and time and never invents rows", () => {
  const mapped = mapSearchResults(
    {
      provider: "exa_direct",
      results: [
        {
          title: "Current price",
          url: "https://example.org/a",
          text: "Price 243.45 EUR at 15:55.",
          published_at: "2026-12-17T08:00:00Z",
        },
        {
          title: "Duplicate",
          url: "https://example.org/a",
          text: "Duplicate URL",
        },
        {
          title: "Invalid URL",
          url: "javascript:alert(1)",
          text: "Ignored",
        },
        {
          title: "Bad date",
          url: "https://example.org/b",
          text: "No usable date",
          published_at: "not a date",
        },
      ],
    },
    "current price",
    123,
  );
  assert.equal(mapped.kind, "results");
  assert.equal(mapped.provider, "ck-mcp");
  assert.equal(mapped.query, "current price");
  assert.equal(mapped.count, 2);
  assert.equal(mapped.tookMs, 123);
  assert.equal(mapped.results[0].url, "https://example.org/a");
  assert.equal(mapped.results[0].snippet, "Price 243.45 EUR at 15:55.");
  assert.equal(mapped.results[0].published, "2026-12-17T08:00:00Z");
  assert.equal(mapped.results[0].siteName, "example.org");
  assert.equal(mapped.results[1].url, "https://example.org/b");
  assert.equal(mapped.results[1].published, undefined);
  assert.ok(mapped.results.length <= MAX_RESULTS);
  assert.equal(mapped.externalContent.untrusted, true);
});

test("empty results and provider errors are never reported as a successful search", () => {
  assert.throws(
    () => mapSearchResults({ results: [] }, "empty", 1),
    (error) => error.code === "no_results",
  );
  assert.equal(payloadError({ results: [] }), null);
  assert.equal(payloadError({ error: { code: "EXA_AUTH_ERROR", reason: "missing" } }), "EXA_AUTH_ERROR: missing");
  assert.throws(
    () => mapSearchResults({ error: { code: "EXA_QUOTA_EXHAUSTED" } }, "q", 1),
    (error) => error.code === "provider_error",
  );
  assert.throws(
    () => mapSearchResults({ nope: true }, "q", 1),
    (error) => error.code === "provider_error",
  );
});

test("requested filters must be confirmed by CK MCP before results are accepted", () => {
  const results = {
    results: [{ title: "T", url: "https://example.org/a", text: "S" }],
  };
  assert.equal(
    filterEchoMissing(
      { ...results, filters: { freshness: "week", domain_filter: ["example.org"] } },
      { freshness: "week", domain_filter: ["example.org"] },
    ),
    false,
  );
  assert.equal(filterEchoMissing(results, { freshness: "week" }), true);
  assert.equal(
    filterEchoMissing(
      { ...results, filters: { freshness: "day" } },
      { freshness: "week" },
    ),
    true,
  );
  assert.throws(
    () => mapSearchResults(results, "q", 1, { freshness: "week" }),
    (error) => error.code === "filters_not_applied",
  );
  const mapped = mapSearchResults(
    { ...results, filters: { freshness: "week", domain_filter: ["example.org"] } },
    "q",
    1,
    { freshness: "week", domain_filter: ["example.org"] },
  );
  assert.equal(mapped.kind, "results");
});

test("unsupported core filters are rejected instead of silently ignored", async () => {
  const tool = providerTool(contextFor("http://127.0.0.1:1/openclaw/mcp"));
  const result = await tool.execute({ query: "fresh", max_tokens: 3000 });
  assert.equal(result.error, "unsupported_filters");
  assert.match(result.message, /max_tokens/);
});

test("supported filters are forwarded to CK MCP web_search", async () => {
  const mock = await startMockMcp();
  try {
    const tool = providerTool(contextFor(mock.url));
    const result = await tool.execute({
      query: "filtered",
      count: 3,
      freshness: "week",
      date_after: "2026-12-01",
      date_before: "2026-12-17",
      domain_filter: ["example.org", "*.example.com"],
    });
    assert.equal(result.kind, "results");
    const call = mock.state.requests.find((entry) => entry.body?.method === "tools/call");
    assert.deepEqual(call.body.params.arguments, {
      query: "filtered",
      num_results: 3,
      structured: true,
      freshness: "week",
      date_after: "2026-12-01",
      date_before: "2026-12-17",
      domain_filter: ["example.org", "*.example.com"],
    });
  } finally {
    await mock.close();
  }
});

test("an older CK MCP without filter echo cannot silently drop filters", async () => {
  const mock = await startMockMcp({ echoFilters: false });
  try {
    const tool = providerTool(contextFor(mock.url));
    const filtered = await tool.execute({ query: "old server", freshness: "week" });
    assert.equal(filtered.error, "filters_not_applied");
    assert.match(filtered.message, /never silently ignored/i);
    // Unfiltered requests remain compatible with the older CK MCP.
    const plain = await tool.execute({ query: "old server" });
    assert.equal(plain.kind, "results");
  } finally {
    await mock.close();
  }
});

test("invalid filter shapes fail before any upstream call", async () => {
  const tool = providerTool(contextFor("http://127.0.0.1:1/openclaw/mcp"));
  const badType = await tool.execute({ query: "bad", freshness: 7 });
  assert.equal(badType.error, "invalid_filters");
  const badDomains = await tool.execute({ query: "bad", domain_filter: "example.org" });
  assert.equal(badDomains.error, "invalid_filters");
  const emptyDomain = await tool.execute({ query: "bad", domain_filter: [""] });
  assert.equal(emptyDomain.error, "invalid_filters");
  const tooMany = await tool.execute({
    query: "bad",
    domain_filter: Array.from({ length: 21 }, (_, i) => `d${i}.example.org`),
  });
  assert.equal(tooMany.error, "invalid_filters");
});

test("provider performs the MCP initialize/tools/call flow and maps SSE results", async () => {
  const mock = await startMockMcp();
  try {
    const tool = providerTool(contextFor(mock.url));
    const result = await tool.execute({ query: "stock price", count: 2 });
    assert.equal(result.kind, "results");
    assert.equal(result.provider, "ck-mcp");
    assert.equal(result.count, 1);
    assert.equal(result.results[0].url, "https://example.org/article");
    assert.equal(mock.state.initializeCount, 1);
    assert.equal(mock.state.toolCallCount, 1);
    const init = mock.state.requests.find((entry) => entry.body?.method === "initialize");
    assert.equal(init.headers.authorization, `Bearer ${TOKEN}`);
    assert.equal(init.headers["mcp-protocol-version"], "2025-11-25");
    const call = mock.state.requests.find((entry) => entry.body?.method === "tools/call");
    assert.equal(call.headers["mcp-session-id"], "mock-session-1");
    assert.deepEqual(call.body.params.arguments, {
      query: "stock price",
      num_results: 2,
      structured: true,
    });
    assert.ok(mock.state.requests.some((entry) => entry.method === "DELETE"));
  } finally {
    await mock.close();
  }
});

test("file-backed token is read per request and rotated without config changes", async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "ck-mcp-token-"));
  const tokenPath = path.join(directory, "token");
  await writeFile(tokenPath, TOKEN + "\n", "utf8");
  const rotated = "rotated-search-token-" + "y".repeat(32);
  const mock = await startMockMcp();
  try {
    const config = {
      plugins: {
        entries: {
          "ck-mcp-search": {
            config: {
              webSearch: {
                baseUrl: mock.url,
                apiKey: `file:${tokenPath}`,
              },
            },
          },
        },
      },
    };
    const tool = providerTool({ config, searchConfig: { timeoutSeconds: 30 } });
    assert.equal((await tool.execute({ query: "first" })).kind, "results");
    let initials = mock.state.requests.filter((entry) => entry.body?.method === "initialize");
    assert.equal(initials.at(-1).headers.authorization, `Bearer ${TOKEN}`);

    await writeFile(tokenPath, rotated + "\n", "utf8");
    assert.equal((await tool.execute({ query: "second" })).kind, "results");
    initials = mock.state.requests.filter((entry) => entry.body?.method === "initialize");
    assert.equal(initials.at(-1).headers.authorization, `Bearer ${rotated}`);
  } finally {
    await mock.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test("missing or invalid file-backed tokens fail closed", async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "ck-mcp-token-"));
  try {
    const configFor = (apiKey) => ({
      config: {
        plugins: {
          entries: { "ck-mcp-search": { config: { webSearch: { baseUrl: "http://127.0.0.1:1/openclaw/mcp", apiKey } } } },
        },
      },
      searchConfig: { timeoutSeconds: 2 },
    });
    const missing = await providerTool(configFor(`file:${path.join(directory, "missing")}`)).execute({
      query: "missing token",
    });
    assert.equal(missing.error, "missing_config");
    await writeFile(path.join(directory, "short"), "short\n", "utf8");
    const short = await providerTool(configFor(`file:${path.join(directory, "short")}`)).execute({
      query: "short token",
    });
    assert.equal(short.error, "invalid_config");
    const traversal = await providerTool(configFor("file:/tmp/../etc/passwd")).execute({
      query: "traversal",
    });
    assert.equal(traversal.error, "invalid_config");
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("provider accepts buffered JSON MCP responses as well as SSE", async () => {
  const mock = await startMockMcp({ sse: false });
  try {
    const tool = providerTool(contextFor(mock.url));
    const result = await tool.execute({ query: "json path" });
    assert.equal(result.count, 1);
  } finally {
    await mock.close();
  }
});

test("provider returns a clear auth error without leaking the token or retrying", async () => {
  const mock = await startMockMcp({
    initializeResponse: async () => ({
      status: 401,
      sse: false,
      body: { error: "invalid_token" },
    }),
  });
  try {
    const tool = providerTool(contextFor(mock.url));
    const result = await tool.execute({ query: "auth failure" });
    assert.equal(result.error, "auth_failed");
    assert.match(result.message, /rejected/i);
    assert.equal(result.message.includes(TOKEN), false);
    assert.equal(mock.state.initializeCount, 1);
    assert.equal(mock.state.toolCallCount, 0);
  } finally {
    await mock.close();
  }
});

test("a CK MCP outage is reported as network_error, not as an empty success", async () => {
  const tool = providerTool(contextFor("http://127.0.0.1:1/openclaw/mcp"));
  const result = await tool.execute({ query: "outage" });
  assert.equal(result.error, "network_error");
  assert.match(result.message, /unreachable/i);
});

test("provider exposes malformed output and upstream errors without raw bodies", async () => {
  const malformed = await startMockMcp({
    searchPayload: { results: "not-an-array" },
  });
  const upstream = await startMockMcp({
    searchPayload: { error: { code: "EXA_QUOTA_EXHAUSTED", reason: "quota" } },
  });
  try {
    const first = await providerTool(contextFor(malformed.url)).execute({ query: "malformed" });
    assert.equal(first.error, "provider_error");
    assert.match(first.message, /malformed_response/);
    const second = await providerTool(contextFor(upstream.url)).execute({ query: "quota" });
    assert.equal(second.error, "provider_error");
    assert.match(second.message, /EXA_QUOTA_EXHAUSTED/);
  } finally {
    await malformed.close();
    await upstream.close();
  }
});

test("tool errors are sanitized even if CK MCP echoes a secret", async () => {
  const mock = await startMockMcp({
    onToolsCall: async () => ({
      body: {
        jsonrpc: "2.0",
        id: 2,
        result: {
          isError: true,
          content: [{ type: "text", text: `upstream rejected ${TOKEN}` }],
        },
      },
    }),
  });
  try {
    const result = await providerTool(contextFor(mock.url)).execute({ query: "redaction" });
    assert.equal(result.error, "tool_error");
    assert.equal(result.message.includes(TOKEN), false);
    assert.match(result.message, /\[REDACTED\]/);
  } finally {
    await mock.close();
  }
});

test("transient 429 and 5xx failures are retried at most once", async () => {
  let calls = 0;
  const mock = await startMockMcp({
    onToolsCall: async () => {
      calls += 1;
      if (calls === 1) {
        return {
          status: 429,
          body: { error: "rate_limited" },
          headers: { "retry-after": "0" },
        };
      }
      return undefined;
    },
  });
  try {
    const payload = await searchViaCkMcp({
      endpoint: mock.url,
      token: TOKEN,
      query: "retry",
      count: 1,
      callerSignal: undefined,
      timeoutMs: 30_000,
      maxAttempts: 2,
      random: () => 0,
    });
    assert.equal(payload.results.length, 1);
    assert.equal(mock.state.toolCallCount, 2);
  } finally {
    await mock.close();
  }

  let failures = 0;
  const failing = await startMockMcp({
    onToolsCall: async () => {
      failures += 1;
      return { status: 503, body: { error: "unavailable" } };
    },
  });
  try {
    await assert.rejects(
      () =>
        searchViaCkMcp({
          endpoint: failing.url,
          token: TOKEN,
          query: "unavailable",
          count: 1,
          timeoutMs: 30_000,
          maxAttempts: 2,
          random: () => 0,
        }),
      (error) => error.code === "server_error" && error.retryable === true,
    );
    assert.equal(failures, 2);
  } finally {
    await failing.close();
  }
});

test("authentication and 404 failures are never retried", async () => {
  let calls = 0;
  const mock = await startMockMcp({
    initializeResponse: async () => {
      calls += 1;
      return { status: 401, sse: false, body: { error: "invalid_token" } };
    },
  });
  try {
    await assert.rejects(
      () =>
        searchViaCkMcp({
          endpoint: mock.url,
          token: TOKEN,
          query: "auth",
          count: 1,
          timeoutMs: 5000,
          maxAttempts: 2,
        }),
      (error) => error.code === "auth_failed" && error.retryable === false,
    );
    assert.equal(calls, 1);
  } finally {
    await mock.close();
  }
});

test("malformed MCP responses and missing sessions fail closed", async () => {
  const noSession = await startMockMcp({
    initializeResponse: async () => ({
      status: 200,
      sse: true,
      body: {
        jsonrpc: "2.0",
        id: 1,
        result: { protocolVersion: "2025-11-25", capabilities: {} },
      },
    }),
  });
  const brokenStream = await startMockMcp({
    onToolsCall: async () => ({
      sse: true,
      body: { jsonrpc: "2.0", id: 2, result: { content: [] } },
    }),
  });
  const brokenJson = await startMockMcp({
    searchPayload: ["not", "an", "object"],
  });
  try {
    await assert.rejects(
      () =>
        searchViaCkMcp({
          endpoint: noSession.url,
          token: TOKEN,
          query: "missing session",
          count: 1,
          timeoutMs: 5000,
          maxAttempts: 1,
        }),
      (error) => error.code === "malformed_response",
    );
    await assert.rejects(
      () =>
        searchViaCkMcp({
          endpoint: brokenStream.url,
          token: TOKEN,
          query: "empty tool content",
          count: 1,
          timeoutMs: 5000,
          maxAttempts: 1,
        }),
      (error) => error.code === "malformed_response",
    );
    const malformedResult = await providerTool(contextFor(brokenJson.url)).execute({
      query: "non-object output",
    });
    assert.equal(malformedResult.error, "provider_error");
    assert.match(malformedResult.message, /malformed_response/);
  } finally {
    await noSession.close();
    await brokenStream.close();
    await brokenJson.close();
  }
});

test("a slow CK MCP response respects the bounded timeout", async () => {
  const mock = await startMockMcp({ callDelayMs: 1400 });
  try {
    await assert.rejects(
      () =>
        searchViaCkMcp({
          endpoint: mock.url,
          token: TOKEN,
          query: "timeout",
          count: 1,
          timeoutMs: 1000,
          maxAttempts: 1,
        }),
      (error) => error.code === "timeout" && error.retryable === false,
    );
  } finally {
    await mock.close();
  }
});

test("oversized responses are rejected before mapping", async () => {
  const mock = await startMockMcp({
    searchPayload: {
      results: [
        {
          title: "Large",
          url: "https://example.org/large",
          text: "x".repeat(5000),
        },
      ],
    },
  });
  try {
    await assert.rejects(
      () =>
        searchViaCkMcp({
          endpoint: mock.url,
          token: TOKEN,
          query: "large",
          count: 1,
          timeoutMs: 5000,
          maxAttempts: 1,
          maxResponseBytes: 1024,
        }),
      (error) => error.code === "response_too_large",
    );
  } finally {
    await mock.close();
  }
});

test("search concurrency is bounded", async () => {
  const mock = await startMockMcp({ callDelayMs: 80 });
  try {
    const requests = Array.from({ length: 8 }, (_, index) =>
      searchViaCkMcp({
        endpoint: mock.url,
        token: TOKEN,
        query: `parallel ${index}`,
        count: 1,
        timeoutMs: 5000,
        maxAttempts: 1,
      }),
    );
    const results = await Promise.all(requests);
    assert.equal(results.length, 8);
    assert.ok(mock.state.maxActiveToolsCalls > 1);
    assert.ok(mock.state.maxActiveToolsCalls <= 4);
  } finally {
    await mock.close();
  }
});

test("caller cancellation and authority revocation stop the request without retry", async () => {
  const mock = await startMockMcp({ callDelayMs: 50 });
  try {
    const controller = new AbortController();
    controller.abort(Object.assign(new Error("cancelled"), { name: "AbortError" }));
    await assert.rejects(
      () =>
        searchViaCkMcp({
          endpoint: mock.url,
          token: TOKEN,
          query: "cancelled",
          count: 1,
          callerSignal: controller.signal,
          timeoutMs: 5000,
        }),
      (error) => error.name === "AbortError",
    );
    assert.equal(mock.state.initializeCount, 0);

    let checks = 0;
    await assert.rejects(
      () =>
        searchViaCkMcp({
          endpoint: mock.url,
          token: TOKEN,
          query: "authority",
          count: 1,
          timeoutMs: 5000,
          assertCurrent: () => {
            checks += 1;
            if (checks > 1) {
              throw new Error("authority revoked");
            }
          },
        }),
      (error) => error.code === "authority_revoked" && error.retryable === false,
    );
    assert.equal(checks, 2);
    assert.equal(mock.state.toolCallCount, 0);
  } finally {
    await mock.close();
  }
});

test("provider configuration errors are clear and contain no tokens", async () => {
  const missingUrl = providerTool(contextFor("", {}));
  const result = await missingUrl.execute({ query: "config" });
  assert.equal(result.error, "missing_config");
  assert.equal(result.message.includes(TOKEN), false);
  const missingToken = providerTool({
    config: {
      plugins: {
        entries: {
          "ck-mcp-search": {
            config: { webSearch: { baseUrl: "http://10.0.0.1:8000/openclaw/mcp" } },
          },
        },
      },
    },
    searchConfig: {},
  });
  const tokenResult = await missingToken.execute({ query: "config" });
  assert.equal(tokenResult.error, "missing_config");
});
