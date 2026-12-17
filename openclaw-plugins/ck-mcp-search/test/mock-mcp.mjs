/** In-process mock of CK MCP's Streamable HTTP /openclaw/mcp endpoint. */
import http from "node:http";

function sendJson(res, status, payload, headers = {}) {
  const raw = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(raw),
    ...headers,
  });
  res.end(raw);
}

function sendSse(res, payload, headers = {}) {
  const raw = `event: message\ndata: ${JSON.stringify(payload)}\n\n`;
  res.writeHead(200, {
    "content-type": "text/event-stream",
    ...headers,
  });
  res.end(raw);
}

const DEFAULT_SEARCH = {
  provider: "exa_direct",
  results: [
    {
      title: "Example result",
      url: "https://example.org/article",
      text: "A bounded snippet with a current fact.",
      published_at: "2026-12-17T08:00:00Z",
    },
  ],
  fallbacks: [],
};

function filtersEcho(args) {
  const echo = {};
  if (typeof args?.freshness === "string" && args.freshness.trim()) {
    echo.freshness = args.freshness.trim().toLowerCase();
  }
  if (typeof args?.date_after === "string" && args.date_after.trim()) {
    echo.date_after = args.date_after.trim();
  }
  if (typeof args?.date_before === "string" && args.date_before.trim()) {
    echo.date_before = args.date_before.trim();
  }
  if (Array.isArray(args?.domain_filter) && args.domain_filter.length) {
    echo.domain_filter = [
      ...new Set(args.domain_filter.map((value) => String(value).trim())),
    ];
  }
  return Object.keys(echo).length > 0 ? echo : null;
}

export async function startMockMcp(options = {}) {
  const state = {
    requests: [],
    activeToolsCalls: 0,
    maxActiveToolsCalls: 0,
    initializeCount: 0,
    toolCallCount: 0,
  };
  const sessionId = options.sessionId ?? "mock-session-1";
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) {
      chunks.push(chunk);
    }
    const raw = Buffer.concat(chunks).toString("utf8");
    let body;
    try {
      body = raw ? JSON.parse(raw) : undefined;
    } catch {
      sendJson(res, 400, { error: "invalid_json" });
      return;
    }
    state.requests.push({
      method: req.method,
      url: req.url,
      headers: req.headers,
      body,
    });
    if (req.method === "DELETE") {
      res.writeHead(202);
      res.end();
      return;
    }
    if (req.method !== "POST") {
      sendJson(res, 405, { error: "method_not_allowed" });
      return;
    }
    if (body?.method === "initialize") {
      state.initializeCount += 1;
      if (options.initializeResponse) {
        const configured = await options.initializeResponse(body, state, req);
        if (configured) {
          if (configured.sse === false) {
            sendJson(res, configured.status ?? 200, configured.body, configured.headers);
          } else {
            sendSse(res, configured.body, configured.headers);
          }
          return;
        }
      }
      const payload = {
        jsonrpc: "2.0",
        id: 1,
        result: {
          protocolVersion: "2025-11-25",
          capabilities: {},
          serverInfo: { name: "mock-ck-mcp", version: "1.0.0" },
        },
      };
      if (options.sse === false) {
        sendJson(res, 200, payload, { "mcp-session-id": sessionId });
      } else {
        sendSse(res, payload, { "mcp-session-id": sessionId });
      }
      return;
    }
    if (body?.method === "notifications/initialized") {
      res.writeHead(options.notificationStatus ?? 202);
      res.end();
      return;
    }
    if (body?.method === "tools/call") {
      state.toolCallCount += 1;
      state.activeToolsCalls += 1;
      state.maxActiveToolsCalls = Math.max(
        state.maxActiveToolsCalls,
        state.activeToolsCalls,
      );
      try {
        const configured = await options.onToolsCall?.(body, state, req);
        const delayMs = configured?.delayMs ?? options.callDelayMs ?? 0;
        if (delayMs) {
          await new Promise((resolve) => setTimeout(resolve, delayMs));
        }
        if (configured) {
          if (configured.sse === false) {
            sendJson(
              res,
              configured.status ?? 200,
              configured.body,
              configured.headers,
            );
          } else if (configured.status && configured.status !== 200) {
            sendJson(
              res,
              configured.status,
              configured.body ?? { error: "mock_error" },
              configured.headers,
            );
          } else {
            sendSse(res, configured.body, configured.headers);
          }
          return;
        }
        const basePayload = options.searchPayload ?? DEFAULT_SEARCH;
        const echoed = options.echoFilters === false ? null : filtersEcho(body?.params?.arguments);
        const searchPayload = echoed ? { ...basePayload, filters: echoed } : basePayload;
        const payload = {
          jsonrpc: "2.0",
          id: 2,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify(searchPayload),
              },
            ],
          },
        };
        if (options.sse === false) {
          sendJson(res, 200, payload);
        } else {
          sendSse(res, payload);
        }
      } catch {
        if (!res.headersSent) {
          sendJson(res, 500, { error: "mock_failure" });
        }
      } finally {
        state.activeToolsCalls -= 1;
      }
      return;
    }
    sendJson(res, 400, { error: "unknown_method" });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}/openclaw/mcp`,
    state,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}
