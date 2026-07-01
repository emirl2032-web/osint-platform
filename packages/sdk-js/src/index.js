/**
 * @osint-platform/sdk — a tiny fetch-based client for the osint-platform REST API.
 * Works in the browser and in Node 18+ (global fetch). Zero dependencies.
 *
 * @example
 *   import { OsintClient } from "@osint-platform/sdk";
 *   const osint = new OsintClient({ baseUrl: "http://127.0.0.1:8787" });
 *   const res = await osint.investigate("example.com");
 *   console.log(res.stats);
 */

export class OsintApiError extends Error {
  constructor(status, message) {
    super(`HTTP ${status}: ${message}`);
    this.name = "OsintApiError";
    this.status = status;
  }
}

export class OsintClient {
  /** @param {{baseUrl?: string, apiKey?: string, fetch?: typeof fetch}} [opts] */
  constructor(opts = {}) {
    this.baseUrl = (opts.baseUrl || "http://127.0.0.1:8787").replace(/\/$/, "");
    this.apiKey = opts.apiKey || null;
    this._fetch = opts.fetch || globalThis.fetch;
    if (!this._fetch) throw new Error("No fetch available; pass opts.fetch in Node <18");
  }

  async _request(method, path, body) {
    const headers = { "Content-Type": "application/json" };
    if (this.apiKey) headers["X-API-Key"] = this.apiKey;
    const res = await this._fetch(this.baseUrl + path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    if (!res.ok) throw new OsintApiError(res.status, text.slice(0, 300));
    return text ? JSON.parse(text) : null;
  }

  health() {
    return this._request("GET", "/health");
  }

  async plugins() {
    return (await this._request("GET", "/plugins")).plugins;
  }

  plugin(name) {
    return this._request("GET", `/plugins/${encodeURIComponent(name)}`);
  }

  /**
   * Run a passive investigation.
   * @param {string} target
   * @param {{type?: string, depth?: number, include?: string[], exclude?: string[],
   *          active?: boolean, save?: boolean}} [opts]
   */
  investigate(target, opts = {}) {
    return this._request("POST", "/investigate", { target, ...opts });
  }

  investigations({ limit = 50, offset = 0 } = {}) {
    return this._request("GET", `/investigations?limit=${limit}&offset=${offset}`);
  }

  investigation(id) {
    return this._request("GET", `/investigations/${encodeURIComponent(id)}`);
  }

  search(query) {
    return this._request("POST", "/search", { query });
  }

  workflowTemplates() {
    return this._request("GET", "/workflows/templates");
  }

  runWorkflow(workflow, target) {
    return this._request("POST", "/workflows/run", { workflow, target });
  }
}

export default OsintClient;
