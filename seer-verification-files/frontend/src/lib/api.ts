
const API_BASE_URL = "/api/v1";

let accessToken: string | null = null;

export function setAccessToken(token: string | null) {
  accessToken = token;
}

export function getAccessToken() {
  return accessToken;
}

export async function request<T>(
  endpoint: string,
  options: RequestInit = {}
): Promise<T> {
  const headers = new Headers(options.headers);

  if (accessToken) {
    headers.set("Authorization", `Bearer ${accessToken}`);
  }

  if (
    options.body &&
    !(options.body instanceof FormData) &&
    !(options.body instanceof URLSearchParams)
  ) {
    headers.set("Content-Type", "application/json");
  }

  let response: Response;

  try {
    response = await fetch(`${API_BASE_URL}${endpoint}`, {
      ...options,
      headers,
    });
  } catch {
    throw new Error(
      "Cannot reach the SEER API. Check that the backend is running " +
        "(docker compose ps) and that the frontend proxy points to it."
    );
  }

  if (!response.ok) {
    const error = await response.json().catch(() => null);

    let message = `Request failed (${response.status})`;

    // FastAPI answers "Not Found" for routes that do not exist: the
    // running backend is older than this dashboard.
    if (response.status === 404 && error?.detail === "Not Found") {
      throw new Error(
        `The running SEER backend does not have ${endpoint.split("?")[0]} yet. ` +
          "Rebuild it so it matches this dashboard: docker compose up -d --build"
      );
    }

    if (response.status === 405) {
      throw new Error(
        "The running SEER backend is older than this dashboard. " +
          "Rebuild it: docker compose up -d --build"
      );
    }

    if (response.status >= 500 && !error?.detail) {
      throw new Error(
        `SEER's server hit an error (${response.status}). ` +
          "See the cause with: docker compose logs api --tail 50"
      );
    }

    if (Array.isArray(error?.detail)) {
      message = error.detail
        .map((item: { loc?: string[]; msg?: string }) => {
          const field = item.loc?.join(" → ") || "Request";
          return `${field}: ${item.msg || "Invalid value"}`;
        })
        .join("\n");
    } else if (typeof error?.detail === "string") {
      message = error.detail;
    } else if (typeof error?.message === "string") {
      message = error.message;
    }

    throw new Error(message);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return response.json() as Promise<T>;
}

export interface LoginResponse {
  access_token: string;
  token_type: string;
}

export interface User {
  id: number;
  email: string;
  organization_id: number;
  role: string;
  is_active: boolean;
}

export interface Alert {
  id: number;
  tenant_id: number;
  event_id: number | null;
  alert_type: string;
  source: string;
  source_alert_id: string | null;
  rule_name: string | null;
  title: string;
  description: string | null;
  severity: number;
  status: string;
  detected_at: string;
  created_at: string;
}

export interface IngestionSource {
  source_type: string;
  description: string;
  input_format: "json" | "text";
}

export interface SourceStatus {
  source: string;
  total_events: number;
  events_24h: number;
  last_event_at: string | null;
}

export interface IngestionKey {
  id: number;
  organization_id: number;
  name: string;
  provider: string;
  key_prefix: string;
  is_active: boolean;
  created_at: string;
  last_used_at: string | null;
}

export interface CreatedIngestionKey extends IngestionKey {
  api_key: string;
}

export interface Product {
  id: string;
  label: string;
  category: string;
  source_type: string;
}

export interface DataSource {
  id: number;
  name: string;
  product: string;
  product_label: string;
  category: string;
  source_type: string;
  hostname: string | null;
  location: string | null;
  key_prefix: string;
  key_active: boolean;
  created_at: string;
  events_received: number;
  last_event_at: string | null;
  last_event_summary: string | null;
  last_test_at: string | null;
  last_test_ip: string | null;
  last_seen_ip: string | null;
  ingest_path: string;
}

export interface CreatedDataSource extends DataSource {
  api_key: string;
}

export interface DetectionRule {
  id: number;
  name: string;
  rule_type: string;
  is_enabled: boolean;
}

export interface SecurityEvent {
  id: number;
  timestamp: string;
  source: string;
  event_type: string;
  severity: number;
  message: string | null;
  action: string | null;
  outcome: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  source_port: number | null;
  destination_port: number | null;
  network_protocol: string | null;
  hostname: string | null;
  agent_id: string | null;
  agent_name: string | null;
  agent_ip: string | null;
  username: string | null;
  process_name: string | null;
  process_id: string | null;
  process_command_line: string | null;
  windows_event_id: string | null;
  logon_type: string | null;
  authentication_package: string | null;
  failure_reason: string | null;
  event_status: string | null;
  rule_id: string | null;
  rule_name: string | null;
  mitre_tactics: string[] | null;
  mitre_techniques: string[] | null;
  raw_data: Record<string, unknown> | null;
  event_metadata: Record<string, unknown> | null;
}

export interface EventFilters {
  q?: string;
  source?: string;
  event_type?: string;
  min_severity?: number;
  hours?: number;
  exclude_event_type?: string;
  limit?: number;
  offset?: number;
}

export interface EventFacets {
  sources: { value: string; count: number }[];
  event_types: { value: string; count: number }[];
}

export const api = {
  login(username: string, password: string) {
    const body = new URLSearchParams();

    body.set("username", username);
    body.set("password", password);

    return request<LoginResponse>("/auth/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body,
    });
  },

  getMe() {
    return request<User>("/auth/me");
  },

  getAlerts() {
    return request<Alert[]>("/alerts/");
  },

  getIngestionSources() {
    return request<IngestionSource[]>("/ingest/sources");
  },

  getSourceStatus() {
    return request<SourceStatus[]>("/ingest/status");
  },

  getIngestionKeys() {
    return request<IngestionKey[]>("/integrations/credentials");
  },

  createIngestionKey(name: string, provider: "seer" | "wazuh" = "seer") {
    return request<CreatedIngestionKey>("/integrations/credentials", {
      method: "POST",
      body: JSON.stringify({ name, provider }),
    });
  },

  revokeIngestionKey(id: number) {
    return request<IngestionKey>(`/integrations/credentials/${id}/revoke`, {
      method: "POST",
    });
  },

  /** One page of events plus the total number that match the filters. */
  async getEvents(filters: EventFilters) {
    const params = new URLSearchParams();

    Object.entries(filters).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== "") {
        params.set(key, String(value));
      }
    });

    const headers = new Headers();

    if (accessToken) {
      headers.set("Authorization", `Bearer ${accessToken}`);
    }

    const response = await fetch(`${API_BASE_URL}/events/?${params}`, { headers });

    if (!response.ok) {
      const error = await response.json().catch(() => null);
      throw new Error(
        typeof error?.detail === "string"
          ? error.detail
          : `Request failed (${response.status})`
      );
    }

    return {
      items: (await response.json()) as SecurityEvent[],
      total: Number(response.headers.get("X-Total-Count") ?? 0),
    };
  },

  getEvent(id: number) {
    return request<SecurityEvent>(`/events/${id}`);
  },

  getEventFacets(hours?: number) {
    return request<EventFacets>(`/events/facets${hours ? `?hours=${hours}` : ""}`);
  },

  getProducts() {
    return request<Product[]>("/data-sources/products");
  },

  getDataSources() {
    return request<DataSource[]>("/data-sources/");
  },

  getDataSource(id: number) {
    return request<DataSource>(`/data-sources/${id}`);
  },

  /** The latest events this device actually delivered. */
  getDataSourceEvents(id: number, limit = 5) {
    return request<SecurityEvent[]>(`/data-sources/${id}/events?limit=${limit}`);
  },

  addDataSource(body: {
    product: string;
    name: string;
    hostname?: string;
    location?: string;
  }) {
    return request<CreatedDataSource>("/data-sources/", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  rotateDataSourceKey(id: number) {
    return request<CreatedDataSource>(`/data-sources/${id}/rotate-key`, {
      method: "POST",
    });
  },

  revokeDataSource(id: number) {
    return request<DataSource>(`/data-sources/${id}/revoke`, { method: "POST" });
  },

  getDetectionRules() {
    return request<DetectionRule[]>("/detection-rules");
  },

  createDetectionRule(body: {
    name: string;
    rule_type: string;
    threshold: number;
    window_minutes: number;
    severity: number;
  }) {
    return request<DetectionRule>("/detection-rules", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },
};