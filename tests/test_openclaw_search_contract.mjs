import assert from "node:assert/strict";
import test from "node:test";

import { mapSearchResults, payloadError } from "../openclaw-plugins/ck-mcp-search/src/mapping.js";

const filters = { domain_filter: ["example.org"] };
const echo = {
  freshness: null,
  date_after: null,
  date_before: null,
  domain_filter: ["example.org"],
  start_published_date: null,
  end_published_date: null,
};

test("unchanged OpenClaw mapping distinguishes filter failure from genuine empty results", () => {
  const failure = {
    error: {
      code: "SEARCH_FILTER_UNVERIFIABLE",
      reason: "all_results_failed_filter_validation",
      configuration_error: false,
    },
  };
  assert.equal(
    payloadError(failure),
    "SEARCH_FILTER_UNVERIFIABLE: all_results_failed_filter_validation",
  );
  assert.throws(
    () => mapSearchResults(failure, "q", 1, filters),
    (error) => error.code === "provider_error"
      && error.message.includes("SEARCH_FILTER_UNVERIFIABLE")
      && error.message.includes("all_results_failed_filter_validation"),
  );

  const empty = { provider: "exa_direct", results: [], filters: echo };
  assert.equal(payloadError(empty), null);
  assert.throws(
    () => mapSearchResults(empty, "q", 1, filters),
    (error) => error.code === "no_results",
  );
});

test("unchanged OpenClaw mapping keeps partial validated rows without inventing dates", () => {
  const mapped = mapSearchResults({
    provider: "exa_direct",
    filters: echo,
    filter_validation: {
      enforcement: "provider_native",
      local_checks: ["domain", "published_date"],
      received: 2,
      returned: 1,
      dropped: { domain_mismatch: 1 },
      unverified_published_date: 1,
    },
    results: [{ title: "Kept", url: "https://example.org/a", text: "synthetic" }],
  }, "q", 1, filters);

  assert.equal(mapped.count, 1);
  assert.equal(mapped.results[0].url, "https://example.org/a");
  assert.equal(mapped.results[0].published, undefined);
});
