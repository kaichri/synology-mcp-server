/**
 * Live integration smoke test for the CK MCP OpenClaw adapter.
 *
 * Usage (never pass secrets on a shared command line in production):
 *   CK_SEARCH_URL=http://127.0.0.1:8000/openclaw/mcp \
 *   CK_SEARCH_TOKEN=<dedicated token> node test/live-search.mjs
 */
import assert from "node:assert/strict";
import { createCkMcpSearchProvider } from "../src/provider.js";

const url = process.env.CK_SEARCH_URL;
const token = process.env.CK_SEARCH_TOKEN;
if (!url || !token) {
  throw new Error("CK_SEARCH_URL and CK_SEARCH_TOKEN are required");
}

const provider = createCkMcpSearchProvider();
const tool = provider.createTool({
  config: {
    plugins: {
      entries: {
        "ck-mcp-search": {
          enabled: true,
          config: { webSearch: { baseUrl: url, apiKey: token } },
        },
      },
    },
  },
  searchConfig: { maxResults: 3, timeoutSeconds: 30 },
});
const result = await tool.execute({
  query: "OpenClaw web_search provider SPI documentation",
  count: 3,
});
assert.equal(result.kind, "results");
assert.ok(result.results.length > 0, "live search must return sources");
for (const row of result.results) {
  assert.match(row.url, /^https?:\/\//);
  assert.equal(typeof row.title, "string");
}
console.log(
  JSON.stringify(
    {
      ok: true,
      provider: result.provider,
      count: result.count,
      tookMs: result.tookMs,
      results: result.results.map(({ title, url: sourceUrl, published }) => ({
        title,
        url: sourceUrl,
        published,
      })),
    },
    null,
    2,
  ),
);
