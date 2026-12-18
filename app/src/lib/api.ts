import { Platform } from "react-native";
import type {
  AlertItem,
  AlertStatus,
  AllowlistRule,
  AuthSession,
  CaptureMode,
  DatasetCatalogResponse,
  DetectionRuleSpec,
  HealthStatus,
  LoginResponse,
  ModelMetrics,
  RetrainStatus,
  SensorStatusSummary,
  SimulationScenario,
  SystemProfile,
  TrafficStat,
  TrainingHistoryEntry,
} from "@/types/nids";

const DEFAULT_API_PORT = 8005;
const TOKEN_STORAGE_KEY = "nids_sentinel_access_token";
let memoryAuthToken: string | null = null;

export function getAuthToken(): string | null {
  if (memoryAuthToken) return memoryAuthToken;
  if (Platform.OS === "web" && typeof window !== "undefined") {
    try {
      const stored = window.localStorage.getItem(TOKEN_STORAGE_KEY);
      if (stored && stored.trim()) {
        memoryAuthToken = stored.trim();
        return memoryAuthToken;
      }
    } catch {
      // Ignore storage access errors in restricted web contexts
    }
  }
  return null;
}

export function setAuthToken(token: string | null): void {
  const clean = token && token.trim() ? token.trim() : null;
  memoryAuthToken = clean;
  if (Platform.OS === "web" && typeof window !== "undefined") {
    try {
      if (clean) {
        window.localStorage.setItem(TOKEN_STORAGE_KEY, clean);
      } else {
        window.localStorage.removeItem(TOKEN_STORAGE_KEY);
      }
    } catch {
      // Ignore storage write errors
    }
  }
}
const ALLOWED_SEVERITIES = new Set(["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"]);
const ALLOWED_MODES = new Set<CaptureMode>(["live", "idle", "simulator"]);
const ALLOWED_SCENARIOS = new Set<SimulationScenario>([
  "normal",
  "syn_flood",
  "port_scan",
  "icmp_sweep",
  "sqli",
  "brute_force",
  "mixed",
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
    const { protocol, hostname, port, origin } = window.location;
    if (
      (hostname === "localhost" || hostname === "127.0.0.1") &&
      (port === "8081" || port === "19006")
    ) {
      const httpProto = protocol === "https:" ? "https:" : "http:";
      return `${httpProto}//${hostname}:${DEFAULT_API_PORT}`;
    }
    if (origin && /^https?:\/\/.+/.test(origin)) {
      return origin.replace(/\/+$/, "");
    }
  }

  return `http://localhost:${DEFAULT_API_PORT}`;
}

function buildWsUrl(path: string): string {
  const base = getApiBaseUrl();
  const wsBase = base
    .replace(/^https:\/\//i, "wss://")
    .replace(/^http:\/\//i, "ws://");
  const token = getAuthToken();
  return token ? `${wsBase}${path}?token=${encodeURIComponent(token)}` : `${wsBase}${path}`;
}

export function getWsAlertsUrl(): string {
  return buildWsUrl("/ws/alerts");
}

export function getWsTelemetryUrl(): string {
  return buildWsUrl("/ws/telemetry");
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
  const token = getAuthToken();
  const response = await fetch(`${getApiBaseUrl()}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers ?? {}),
    },
  });

  if (!response.ok) {
    let detailMessage = "";
    const text = await response.text().catch(() => "");
    try {
      const parsed = JSON.parse(text) as { detail?: string };
      if (parsed?.detail) detailMessage = parsed.detail;
    } catch {
      detailMessage = text;
    }
    throw new Error(
      detailMessage || `Request failed (${response.status} ${response.statusText})`
    );
  }

  return (await response.json()) as T;
}

export async function loginWithCredentials(
  username: string,
  password: string
): Promise<LoginResponse> {
  const res = await requestJson<LoginResponse>("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({ username, password }),
  });
  if (res.access_token) {
    setAuthToken(res.access_token);
  }
  return res;
}

export async function fetchAuthSession(): Promise<AuthSession> {
  return requestJson<AuthSession>("/api/auth/me");
}

export async function downloadAlertsCsv(severity?: string): Promise<void> {
  const url = getExportCsvUrl(severity);
  const token = getAuthToken();
  const response = await fetch(url, {
    headers: token ? { Authorization: `Bearer ${token}` } : undefined,
  });
  if (!response.ok) {
    throw new Error(`Export failed (${response.status} ${response.statusText})`);
  }
  if (Platform.OS === "web" && typeof document !== "undefined") {
    const blob = await response.blob();
    const blobUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = blobUrl;
    link.download = "nids_alerts.csv";
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
  }
}

export async function fetchRecentAlerts(params?: {
  limit?: number;
  severity?: string;
  sensor_id?: string;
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
  if (params?.sensor_id && params.sensor_id !== "ALL") {
    search.set("sensor_id", params.sensor_id.trim());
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

export async function postCaptureMode(
  mode: CaptureMode,
  iface?: string | null
): Promise<{
  status?: string;
  mode?: string;
  requested_mode?: string;
  interface?: string | null;
  fallback_reason?: string | null;
  stats?: TrafficStat;
}> {
  if (!ALLOWED_MODES.has(mode)) {
    throw new Error(`Unsupported capture mode: ${String(mode)}`);
  }
  const payload: { mode: CaptureMode; interface?: string | null } = { mode };
  if (iface && iface.trim()) {
    payload.interface = iface.trim();
  }
  return requestJson("/api/capture/mode", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function updateAlertStatus(
  alertId: string,
  status: AlertStatus
): Promise<AlertItem> {
  return requestJson<AlertItem>(`/api/alerts/${encodeURIComponent(alertId)}/status`, {
    method: "PATCH",
    body: JSON.stringify({ status }),
  });
}

export async function fetchAllowlistRules(): Promise<{
  items: AllowlistRule[];
  total: number;
}> {
  return requestJson<{ items: AllowlistRule[]; total: number }>("/api/allowlist");
}

export async function createAllowlistRule(payload: {
  src_ip: string;
  dst_port?: number | null;
  attack_family?: string | null;
  reason?: string;
}): Promise<AllowlistRule> {
  return requestJson<AllowlistRule>("/api/allowlist", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function deleteAllowlistRule(ruleId: string): Promise<{
  status: string;
  id: string;
}> {
  return requestJson<{ status: string; id: string }>(
    `/api/allowlist/${encodeURIComponent(ruleId)}`,
    { method: "DELETE" }
  );
}

export async function fetchDetectionRules(): Promise<{
  items: DetectionRuleSpec[];
  total: number;
}> {
  return requestJson<{ items: DetectionRuleSpec[]; total: number }>("/api/rules");
}

export async function updateRuleThresholds(payload: {
  port_scan_threshold?: number;
  syn_flood_threshold?: number;
  icmp_sweep_threshold?: number;
  brute_force_threshold?: number;
}): Promise<{
  status: string;
  thresholds: Record<string, number>;
  items: DetectionRuleSpec[];
}> {
  return requestJson("/api/rules/thresholds", {
    method: "PATCH",
    body: JSON.stringify(payload),
  });
}

export async function fetchSensors(): Promise<{
  items: SensorStatusSummary[];
  total: number;
}> {
  return requestJson<{ items: SensorStatusSummary[]; total: number }>("/api/sensors");
}

async function uploadFormFile<T>(path: string, file: File): Promise<T> {
  const form = new FormData();
  form.append("file", file);
  const token = getAuthToken();
  const response = await fetch(`${getApiBaseUrl()}${path}`, {
    method: "POST",
    headers: token ? { Authorization: `Bearer ${token}` } : undefined,
    body: form,
  });
  if (!response.ok) {
    const text = await response.text().catch(() => "");
    throw new Error(text || `Upload failed (${response.status})`);
  }
  return (await response.json()) as T;
}

export async function uploadDatasetFile(file: File): Promise<{
  status: string;
  filename: string;
  rows: number;
  size_bytes: number;
}> {
  return uploadFormFile("/api/datasets/upload", file);
}

export async function uploadPcapReplay(file: File): Promise<{
  status: string;
  filename: string;
  packets_parsed: number;
  alerts_generated: number;
  stats?: TrafficStat;
}> {
  return uploadFormFile("/api/capture/pcap", file);
}

export async function triggerModelRetrain(
  filename?: string | null,
  fastMode = true
): Promise<RetrainStatus> {
  return requestJson<RetrainStatus>("/api/models/retrain", {
    method: "POST",
    body: JSON.stringify({ filename: filename ?? null, fast_mode: fastMode }),
  });
}

export async function fetchRetrainStatus(): Promise<RetrainStatus> {
  return requestJson<RetrainStatus>("/api/models/retrain/status");
}
