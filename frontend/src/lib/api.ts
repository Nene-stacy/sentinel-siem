
const API_BASE_URL = "/api/v1";

let accessToken: string | null = null;

export function setAccessToken(token: string | null) {
  accessToken = token;
}

export function getAccessToken() {
  return accessToken;
}

async function request<T>(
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

  const response = await fetch(`${API_BASE_URL}${endpoint}`, {
    ...options,
    headers,
  });

  if (!response.ok) {
    const error = await response.json().catch(() => null);

    let message = `Request failed (${response.status})`;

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
};