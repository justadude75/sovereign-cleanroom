/**
 * Zero-dependency ES Module client for Sovereign Mesh Gateway & Enterprise Clean Room REST APIs.
 */
export class CleanRoomApiError extends Error {
  constructor(status, body) {
    super(`HTTP ${status}: ${body}`);
    this.status = status;
    this.body = body;
  }
}

export class CleanRoomClient {
  constructor({ baseUrl, tenantId, apiKey }) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.tenantId = tenantId;
    this.apiKey = apiKey;
  }

  async _req(method, path, body) {
    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${this.apiKey}`,
        "Content-Type": "application/json",
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    if (!res.ok) {
      throw new CleanRoomApiError(res.status, text);
    }
    return JSON.parse(text);
  }

  listTenants() {
    return this._req("GET", "/api/v1/tenants");
  }

  analytics() {
    return this._req("GET", `/api/v1/tenants/${this.tenantId}/analytics`);
  }

  budget() {
    return this._req("GET", `/api/v1/cleanroom/${this.tenantId}/budget`);
  }

  auditLog() {
    return this._req("GET", `/api/v1/cleanroom/${this.tenantId}/audit`);
  }

  query(queryBody) {
    return this._req("POST", `/api/v1/cleanroom/${this.tenantId}/query`, queryBody);
  }
}
