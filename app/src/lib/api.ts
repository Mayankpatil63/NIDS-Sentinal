import { Platform } from "react-native";
import type {
  AlertItem,
  CaptureMode,
  DatasetCatalogResponse,
  HealthStatus,
  ModelMetrics,
  SimulationScenario,
  SystemProfile,
  TrafficStat,
  TrainingHistoryEntry,
} from "@/types/nids";

const DEFAULT_API_PORT = 8000;
const ALLOWED_SEVERITIES = new Set(["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"]);
const ALLOWED_MODES = new Set<CaptureMode>(["live", "idle", "simulator"]);
const ALLOWED_SCENARIOS = new Set<SimulationScenario>([
  "normal",
  "syn_flood",
  "port_scan",
  "icmp_sweep",
  "stop",
]);

function normalizeSafeBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, "");
  if (!/^https?:\/\/[A-Za-z0-9.\-:]+(:\d+)?(\/.*)?$/.test(trimmed)) {
    return `http://127.0.0.1:${DEFAULT_API_PORT}`;
  }
  return trimmed;
}

export function getApiBaseUrl(): string {
  const envUrl = process.env.EXPO_PUBLIC_API_URL?.trim();
  if (envUrl) {
    return normalizeSafeBaseUrl(envUrl);
  }

  if (Platform.OS === "web" && typeof window !== "undefined") {
    const { protocol, hostname } = window.location;
    if (hostname && /^[A-Za-z0-9.\-:]+$/.test(hostname)) {
      const httpProto = protocol === "https:" ? "https:" : "http:";
      return `${httpProto}//${hostname}:${DEFAULT_API_PORT}`;
    }
  }

  return `http://localhost:${DEFAULT_API_PORT}`;
}

export function getWsAlertsUrl(): string {
  const base = getApiBaseUrl();
  const wsBase = base
    .replace(/^https:\/\//i, "wss://")
    .replace(/^http:\/\//i, "ws://");
  return `${wsBase}/ws/alerts`;
}

export function getExportCsvUrl(severity?: string): string {
  const base = getApiBaseUrl();
  const normalized = severity?.trim().toUpperCase();
  if (normalized && normalized !== "ALL") {
    if (!ALLOWED_SEVERITIES.has(normalized)) {
      throw new Error(`Invalid severity filter: ${severity}`);
    }
    return `${base}/api/export/csv?severity=${encodeURIComponent(normalized)}`;
  }
  return `${base}/api/export/csv`;
}

async function requestJson<T>(
  path: string,
  init?: RequestInit
): Promise<T> {
  const response = await fetch(`${getApiBaseUrl()}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
  });

  if (!response.ok) {
    const text = await response.text().catch(() => "");
    throw new Error(
      text || `Request failed (${response.status} ${response.statusText})`
    );
  }

  return (await response.json()) as T;
}

export async function fetchRecentAlerts(params?: {
  limit?: number;
  severity?: string;
}): Promise<AlertItem[]> {
  const search = new URLSearchParams();
  if (params?.limit !== undefined) {
    const bounded = Math.min(500, Math.max(1, Math.trunc(params.limit)));
    search.set("limit", String(bounded));
  }
  if (params?.severity) {
    const sev = params.severity.trim().toUpperCase();
    if (!ALLOWED_SEVERITIES.has(sev)) {
      throw new Error(`Invalid severity filter: ${params.severity}`);
    }
    if (sev !== "ALL") {
      search.set("severity", sev);
    }
  }
  const qs = search.toString();
  const data = await requestJson<
    AlertItem[] | { items?: AlertItem[]; alerts?: AlertItem[] }
  >(`/api/alerts${qs ? `?${qs}` : ""}`);
  return Array.isArray(data) ? data : (data.items ?? data.alerts ?? []);
}

export async function fetchTrafficStats(): Promise<TrafficStat> {
  const data = await requestJson<
    TrafficStat | { current?: TrafficStat; history?: TrafficStat[] }
  >("/api/stats");
  return "current" in data && data.current ? data.current : (data as TrafficStat);
}

export async function fetchTrafficStatsBundle(): Promise<{
  current: TrafficStat | null;
  history: TrafficStat[];
}> {
  const data = await requestJson<
    TrafficStat | { current?: TrafficStat; history?: TrafficStat[] }
  >("/api/stats");
  if ("current" in data) {
    return {
      current: data.current ?? null,
      history: Array.isArray(data.history) ? data.history : [],
    };
  }
  return { current: data as TrafficStat, history: [] };
}

export async function fetchModelMetrics(): Promise<ModelMetrics> {
  return requestJson<ModelMetrics>("/api/metrics");
}

export async function fetchDatasetCatalog(): Promise<DatasetCatalogResponse> {
  return requestJson<DatasetCatalogResponse>("/api/datasets");
}

export async function fetchTrainingHistory(
  limit = 40
): Promise<{ items: TrainingHistoryEntry[]; total: number }> {
  return requestJson<{ items: TrainingHistoryEntry[]; total: number }>(
    `/api/training/history?limit=${limit}`
  );
}

export async function postSimulationScenario(
  scenario: SimulationScenario
): Promise<{ status?: string; scenario?: string; stats?: TrafficStat }> {
  if (!ALLOWED_SCENARIOS.has(scenario)) {
    throw new Error(`Unsupported scenario: ${String(scenario)}`);
  }
  return requestJson("/api/simulate", {
    method: "POST",
    body: JSON.stringify({ scenario }),
  });
}

export async function fetchHealthStatus(): Promise<HealthStatus> {
  return requestJson<HealthStatus>("/api/health");
}

export async function fetchSystemProfile(): Promise<SystemProfile> {
  return requestJson<SystemProfile>("/api/system/profile");
}

export async function deleteAllAlerts(): Promise<{
  status: string;
  deleted: number;
}> {
  return requestJson<{ status: string; deleted: number }>("/api/alerts", {
    method: "DELETE",
  });
}

export async function postCaptureMode(mode: CaptureMode): Promise<{
  status?: string;
  mode?: string;
  requested_mode?: string;
  fallback_reason?: string | null;
  stats?: TrafficStat;
}> {
  if (!ALLOWED_MODES.has(mode)) {
    throw new Error(`Unsupported capture mode: ${String(mode)}`);
  }
  return requestJson("/api/capture/mode", {
    method: "POST",
    body: JSON.stringify({ mode }),
  });
}
