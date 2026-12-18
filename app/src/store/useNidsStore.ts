import { create } from "zustand";
import {
  deleteAllAlerts,
  fetchAuthSession,
  fetchRecentAlerts,
  fetchTrafficStatsBundle,
  getWsAlertsUrl,
  loginWithCredentials,
  postCaptureMode,
  postSimulationScenario,
  setAuthToken,
} from "@/lib/api";
import { formatShortTime } from "@/lib/format";
import type {
  AlertItem,
  CaptureMode,
  ConnectionStatus,
  Severity,
  SimulationScenario,
  ThroughputPoint,
  TrafficStat,
  UserRole,
  WsIncomingMessage,
} from "@/types/nids";

import type { SystemSiteStatus } from "@/components/SystemStatusScreen";

const MAX_LIVE_ALERTS = 150;
const MAX_THROUGHPUT_POINTS = 30;
const FLUSH_INTERVAL_MS = 150;
const INITIAL_RECONNECT_MS = 1000;
const MAX_RECONNECT_MS = 10000;

interface NidsState {
  connectionStatus: ConnectionStatus;
  alerts: AlertItem[];
  stats: TrafficStat | null;
  throughputHistory: ThroughputPoint[];
  severityFilter: "ALL" | Severity;
  selectedAlert: AlertItem | null;
  activeScenario: SimulationScenario;
  captureMode: CaptureMode;
  isCommandPending: boolean;
  lastError: string | null;
  previewStatusMode: SystemSiteStatus | null;

  authLoaded: boolean;
  authEnabled: boolean;
  allowPublicViewer: boolean;
  allowLiveCapture: boolean;
  authenticated: boolean;
  username: string;
  userRole: UserRole;
  showLoginModal: boolean;
  authError: string | null;
  isAuthPending: boolean;

  setSeverityFilter: (filter: "ALL" | Severity) => void;
  setSelectedAlert: (alert: AlertItem | null) => void;
  clearError: () => void;
  setPreviewStatusMode: (mode: SystemSiteStatus | null) => void;
  openLoginModal: () => void;
  closeLoginModal: () => void;
  loadAuthSession: () => Promise<void>;
  signIn: (username: string, password: string) => Promise<boolean>;
  signOut: () => Promise<void>;
  hydrateInitial: () => Promise<void>;
  connectWebSocket: () => void;
  disconnectWebSocket: () => void;
  setCaptureMode: (mode: CaptureMode) => Promise<void>;
  triggerSimulation: (scenario: SimulationScenario) => Promise<void>;
  clearStoredAlerts: () => Promise<void>;
}

// Module-level socket & buffering state to keep Zustand updates batched (~150ms)
let socket: WebSocket | null = null;
let shouldReconnect = false;
let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
let reconnectDelayMs = INITIAL_RECONNECT_MS;
let flushTimer: ReturnType<typeof setTimeout> | null = null;
let pendingAlerts: AlertItem[] = [];
let pendingStats: TrafficStat | null = null;

function mergeAlerts(incoming: AlertItem[], existing: AlertItem[]): AlertItem[] {
  if (incoming.length === 0) return existing;
  const seen = new Set<string>();
  const merged: AlertItem[] = [];

  for (const item of incoming) {
    if (item && item.id && !seen.has(item.id)) {
      seen.add(item.id);
      merged.push(item);
    }
  }
  for (const item of existing) {
    if (item && item.id && !seen.has(item.id)) {
      seen.add(item.id);
      merged.push(item);
    }
  }

  return merged.slice(0, MAX_LIVE_ALERTS);
}

function toThroughputPoint(stat: TrafficStat): ThroughputPoint {
  return {
    label: formatShortTime(stat.timestamp),
    value: Math.max(0, Math.round(stat.packets_per_sec ?? 0)),
    threats: Math.max(0, Math.round(stat.active_threats ?? 0)),
  };
}

function appendThroughputPoint(
  history: ThroughputPoint[],
  stat: TrafficStat
): ThroughputPoint[] {
  const nextPoint = toThroughputPoint(stat);
  const next = [...history, nextPoint];
  return next.slice(-MAX_THROUGHPUT_POINTS);
}

function normalizeCaptureMode(mode?: string): CaptureMode {
  if (mode === "live") return "live";
  if (mode === "simulator") return "simulator";
  return "idle";
}

function normalizeScenario(scenario?: string): SimulationScenario {
  switch (scenario) {
    case "normal":
    case "syn_flood":
    case "port_scan":
    case "icmp_sweep":
    case "sqli":
    case "brute_force":
    case "mixed":
    case "stop":
      return scenario;
    default:
      return "stop";
  }
}

function clearTimers(): void {
  if (reconnectTimer !== null) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  if (flushTimer !== null) {
    clearTimeout(flushTimer);
    flushTimer = null;
  }
}

export const useNidsStore = create<NidsState>((set, get) => {
  const flushBufferedUpdates = () => {
    flushTimer = null;
    const alertsToFlush = pendingAlerts;
    const statsToFlush = pendingStats;
    pendingAlerts = [];
    pendingStats = null;

    if (alertsToFlush.length === 0 && !statsToFlush) {
      return;
    }

    set((state) => {
      const nextAlerts =
        alertsToFlush.length > 0
          ? mergeAlerts([...alertsToFlush].reverse(), state.alerts)
          : state.alerts;

      if (!statsToFlush) {
        return { alerts: nextAlerts };
      }

      return {
        alerts: nextAlerts,
        stats: statsToFlush,
        throughputHistory: appendThroughputPoint(
          state.throughputHistory,
          statsToFlush
        ),
        captureMode: normalizeCaptureMode(statsToFlush.capture_mode),
        activeScenario: normalizeScenario(statsToFlush.simulation_scenario),
      };
    });
  };

  const scheduleFlush = () => {
    if (flushTimer === null) {
      flushTimer = setTimeout(flushBufferedUpdates, FLUSH_INTERVAL_MS);
    }
  };

  const scheduleReconnect = () => {
    if (!shouldReconnect || reconnectTimer !== null) return;
    const delay = reconnectDelayMs;
    reconnectDelayMs = Math.min(
      Math.round(reconnectDelayMs * 1.5),
      MAX_RECONNECT_MS
    );

    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      if (shouldReconnect) {
        get().connectWebSocket();
      }
    }, delay);
  };

  return {
    connectionStatus: "disconnected",
    alerts: [],
    stats: null,
    throughputHistory: [],
    severityFilter: "ALL",
    selectedAlert: null,
    activeScenario: "stop",
    captureMode: "live",
    isCommandPending: false,
    lastError: null,
    previewStatusMode: null,

    authLoaded: false,
    authEnabled: false,
    allowPublicViewer: false,
    allowLiveCapture: true,
    authenticated: false,
    username: "local-admin",
    userRole: "admin",
    showLoginModal: false,
    authError: null,
    isAuthPending: false,

    setSeverityFilter: (filter) => set({ severityFilter: filter }),
    setSelectedAlert: (alert) => set({ selectedAlert: alert }),
    clearError: () => set({ lastError: null }),
    setPreviewStatusMode: (mode) => set({ previewStatusMode: mode }),
    openLoginModal: () => set({ showLoginModal: true, authError: null }),
    closeLoginModal: () => set({ showLoginModal: false, authError: null }),

    loadAuthSession: async () => {
      try {
        const session = await fetchAuthSession();
        if (session.auth_enabled && !session.authenticated) {
          setAuthToken(null);
        }
        set({
          authLoaded: true,
          authEnabled: session.auth_enabled,
          allowPublicViewer: session.allow_public_viewer,
          allowLiveCapture: session.allow_live_capture,
          authenticated: session.authenticated,
          username: session.username,
          userRole: session.role,
        });
      } catch {
        set({ authLoaded: true });
      }
    },

    signIn: async (username, password) => {
      set({ isAuthPending: true, authError: null });
      try {
        const res = await loginWithCredentials(username, password);
        set({
          authLoaded: true,
          authEnabled: res.auth_enabled,
          authenticated: true,
          username: res.username,
          userRole: res.role,
          showLoginModal: false,
          isAuthPending: false,
          authError: null,
        });
        get().disconnectWebSocket();
        await get().loadAuthSession();
        await get().hydrateInitial();
        get().connectWebSocket();
        return true;
      } catch (err) {
        set({
          isAuthPending: false,
          authError:
            err instanceof Error ? err.message : "Authentication failed.",
        });
        return false;
      }
    },

    signOut: async () => {
      setAuthToken(null);
      get().disconnectWebSocket();
      set({
        authenticated: false,
        username: "guest",
        userRole: "viewer",
        authError: null,
      });
      await get().loadAuthSession();
      const s = get();
      if (!s.authEnabled || s.allowPublicViewer) {
        await get().hydrateInitial();
        get().connectWebSocket();
      } else {
        set({ alerts: [], throughputHistory: [] });
      }
    },

    hydrateInitial: async () => {
      const state = get();
      if (state.authEnabled && !state.allowPublicViewer && !state.authenticated) {
        return;
      }
      const [statsResult, alertsResult] = await Promise.allSettled([
        fetchTrafficStatsBundle(),
        fetchRecentAlerts({ limit: 50 }),
      ]);

      set((state) => {
        const updates: Partial<NidsState> = {};

        if (alertsResult.status === "fulfilled") {
          updates.alerts = mergeAlerts(alertsResult.value, state.alerts);
        }

        if (statsResult.status === "fulfilled" && statsResult.value.current) {
          const { current: stat, history } = statsResult.value;
          updates.stats = stat;
          updates.captureMode = normalizeCaptureMode(stat.capture_mode);
          updates.activeScenario = normalizeScenario(stat.simulation_scenario);
          if (state.throughputHistory.length === 0) {
            updates.throughputHistory =
              history.length > 0
                ? history.slice(-MAX_THROUGHPUT_POINTS).map(toThroughputPoint)
                : [toThroughputPoint(stat)];
          }
        }

        return updates;
      });
    },

    connectWebSocket: () => {
      const currentState = get();
      if (
        currentState.authEnabled &&
        !currentState.allowPublicViewer &&
        !currentState.authenticated
      ) {
        return;
      }
      shouldReconnect = true;

      if (
        socket &&
        (socket.readyState === WebSocket.OPEN ||
          socket.readyState === WebSocket.CONNECTING)
      ) {
        return;
      }

      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }

      set({ connectionStatus: "connecting" });

      try {
        const ws = new WebSocket(getWsAlertsUrl());
        socket = ws;

        ws.onopen = () => {
          if (socket !== ws) return;
          reconnectDelayMs = INITIAL_RECONNECT_MS;
          set({ connectionStatus: "connected", lastError: null });
        };

        ws.onmessage = (event) => {
          if (socket !== ws || typeof event.data !== "string") return;
          let parsed: WsIncomingMessage;
          try {
            parsed = JSON.parse(event.data) as WsIncomingMessage;
          } catch {
            return;
          }

          if (parsed.type === "snapshot") {
            const snapshotAlerts =
              parsed.alerts ?? parsed.data?.alerts ?? [];
            const snapshotStats =
              parsed.stats ?? parsed.data?.stats ?? null;
            const snapshotHistory =
              parsed.history ?? parsed.data?.history ?? [];

            pendingAlerts = [];
            pendingStats = null;

            set((state) => {
              const historyPoints =
                snapshotHistory.length > 0
                  ? snapshotHistory
                      .slice(-MAX_THROUGHPUT_POINTS)
                      .map(toThroughputPoint)
                  : snapshotStats
                    ? appendThroughputPoint(
                        state.throughputHistory,
                        snapshotStats
                      )
                    : state.throughputHistory;

              return {
                alerts: mergeAlerts(snapshotAlerts, state.alerts),
                stats: snapshotStats ?? state.stats,
                throughputHistory: historyPoints,
                captureMode: snapshotStats
                  ? normalizeCaptureMode(snapshotStats.capture_mode)
                  : state.captureMode,
                activeScenario: snapshotStats
                  ? normalizeScenario(snapshotStats.simulation_scenario)
                  : state.activeScenario,
              };
            });
            return;
          }

          if (parsed.type === "alert") {
            const alert = parsed.data ?? parsed.alert;
            if (alert) {
              pendingAlerts.push(alert);
              scheduleFlush();
            }
            return;
          }

          if (parsed.type === "stats") {
            const stat = parsed.data ?? parsed.stats;
            if (stat) {
              pendingStats = stat;
              scheduleFlush();
            }
          }
        };

        ws.onerror = () => {
          if (socket !== ws) return;
          set({ connectionStatus: "disconnected" });
        };

        ws.onclose = () => {
          if (socket === ws) {
            socket = null;
          }
          set({ connectionStatus: "disconnected" });
          scheduleReconnect();
        };
      } catch (err) {
        socket = null;
        set({
          connectionStatus: "disconnected",
          lastError:
            err instanceof Error
              ? err.message
              : "Failed to open telemetry WebSocket",
        });
        scheduleReconnect();
      }
    },

    disconnectWebSocket: () => {
      shouldReconnect = false;
      clearTimers();
      pendingAlerts = [];
      pendingStats = null;

      if (socket) {
        const activeSocket = socket;
        socket = null;
        try {
          activeSocket.close();
        } catch {
          // Ignore close errors during teardown
        }
      }

      set({ connectionStatus: "disconnected" });
    },

    setCaptureMode: async (mode) => {
      set({ isCommandPending: true, lastError: null });
      try {
        const res = await postCaptureMode(mode);
        set((state) => ({
          captureMode: normalizeCaptureMode(res.mode ?? mode),
          stats: res.stats ?? state.stats,
          isCommandPending: false,
          lastError: res.fallback_reason ? res.fallback_reason : null,
        }));
      } catch (err) {
        set({
          isCommandPending: false,
          lastError:
            err instanceof Error
              ? err.message
              : `Failed to switch capture mode to ${mode}`,
        });
      }
    },

    triggerSimulation: async (scenario) => {
      set({ isCommandPending: true, lastError: null });
      try {
        const res = await postSimulationScenario(scenario);
        set((state) => ({
          activeScenario: normalizeScenario(res.scenario ?? scenario),
          captureMode:
            scenario === "stop" ? state.captureMode : "simulator",
          stats: res.stats ?? state.stats,
          isCommandPending: false,
        }));
      } catch (err) {
        set({
          isCommandPending: false,
          lastError:
            err instanceof Error
              ? err.message
              : `Failed to start simulation scenario ${scenario}`,
        });
      }
    },

    clearStoredAlerts: async () => {
      set({ isCommandPending: true, lastError: null });
      try {
        await deleteAllAlerts();
        set((state) => ({
          alerts: [],
          selectedAlert: null,
          isCommandPending: false,
          stats: state.stats
            ? {
                ...state.stats,
                active_threats: 0,
                flagged_ips: 0,
                severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
                family_counts: {},
              }
            : null,
        }));
      } catch (err) {
        set({
          isCommandPending: false,
          lastError:
            err instanceof Error
              ? err.message
              : "Failed to clear stored alerts",
        });
      }
    },
  };
});
