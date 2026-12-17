/**
 * CK MCP Search plugin entry.
 *
 * Deliberately imports no OpenClaw core internals; the manifest declares the
 * provider contract and this module only registers the public provider API.
 */
import { createCkMcpSearchProvider } from "./src/provider.js";

export default {
  id: "ck-mcp-search",
  name: "CK MCP Search",
  description: "Native OpenClaw web_search provider backed by CK MCP.",
  register(api) {
    api.registerWebSearchProvider(createCkMcpSearchProvider());
  },
};
