/** Error type shared by the CK MCP search client and result mapper. */
export class CkMcpError extends Error {
  constructor(code, message, options = {}) {
    super(message);
    this.name = "CkMcpError";
    this.code = code;
    this.retryable = options.retryable === true;
    this.retryAfterMs = Number.isFinite(options.retryAfterMs) ? options.retryAfterMs : 0;
  }
}
