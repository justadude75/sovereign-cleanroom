export class CleanRoomApiError extends Error {
  status: number;
  body: string;
  constructor(status: number, body: string);
}

export interface CleanRoomClientOptions {
  baseUrl: string;
  tenantId: string;
  apiKey: string;
}

export class CleanRoomClient {
  constructor(options: CleanRoomClientOptions);
  listTenants(): Promise<{ tenants: string[] }>;
  analytics(): Promise<Record<string, unknown>>;
  budget(): Promise<Record<string, unknown>>;
  auditLog(): Promise<{ tenant_id: string; receipts: Array<Record<string, unknown>> }>;
  query(queryBody: Record<string, unknown>): Promise<Record<string, unknown>>;
}
