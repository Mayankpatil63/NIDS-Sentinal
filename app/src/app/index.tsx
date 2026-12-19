import React, { useEffect, useMemo, useState } from "react";
import { FlatList, Pressable, Text, View } from "react-native";
import { useIsFocused } from "@react-navigation/native";
import { useQuery } from "@tanstack/react-query";
import {
  ChevronDown,
  ChevronUp,
  Cpu,
  Database,
  Lock,
  LogIn,
  LogOut,
  Network,
  Radio,
  RefreshCw,
  ShieldCheck,
  ShieldExclamationPoint,
  Wifi,
  WifiOff,
  X,
} from "lucide-react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { AlertDetailSheet } from "@/components/AlertDetailSheet";
import { AlertFeedItem } from "@/components/AlertFeedItem";
import { AttackBreakdownCard } from "@/components/AttackBreakdownCard";
import ElectricLogo from "@/components/ElectricLogo";
import GlitchText from "@/components/GlitchText";
import { LiveCaptureControls } from "@/components/LiveCaptureControls";
import { SeverityCards } from "@/components/SeverityCards";
import { ThroughputChart } from "@/components/ThroughputChart";
import { fetchHealthStatus } from "@/lib/api";
import { SEVERITY_CONFIG, SEVERITY_ORDER } from "@/lib/severity";
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import { useNidsStore } from "@/store/useNidsStore";
import type { AlertItem, Severity } from "@/types/nids";

const FILTER_OPTIONS: ("ALL" | Severity)[] = ["ALL", ...SEVERITY_ORDER];

const NIDS_LOGO_SVG = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(
  '<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128"><path d="M64 10L18 28v34c0 28.5 19.6 52.8 46 58 26.4-5.2 46-29.5 46-58V28L64 10z" fill="#fff"/></svg>'
)}`;

export default function LiveMonitorScreen() {
  const isFocused = useIsFocused();
  const [showSystemDrawer, setShowSystemDrawer] = useState(false);
  const connectionStatus = useNidsStore((s) => s.connectionStatus);
  const alerts = useNidsStore((s) => s.alerts);
  const stats = useNidsStore((s) => s.stats);
  const throughputHistory = useNidsStore((s) => s.throughputHistory);
  const severityFilter = useNidsStore((s) => s.severityFilter);
  const selectedAlert = useNidsStore((s) => s.selectedAlert);
  const captureMode = useNidsStore((s) => s.captureMode);
  const activeScenario = useNidsStore((s) => s.activeScenario);
  const isCommandPending = useNidsStore((s) => s.isCommandPending);
  const lastError = useNidsStore((s) => s.lastError);
  const authLoaded = useNidsStore((s) => s.authLoaded);
  const authEnabled = useNidsStore((s) => s.authEnabled);
  const allowPublicViewer = useNidsStore((s) => s.allowPublicViewer);
  const allowLiveCapture = useNidsStore((s) => s.allowLiveCapture);
  const authenticated = useNidsStore((s) => s.authenticated);
  const userRole = useNidsStore((s) => s.userRole);
  const openLoginModal = useNidsStore((s) => s.openLoginModal);
  const signOut = useNidsStore((s) => s.signOut);

  const setSeverityFilter = useNidsStore((s) => s.setSeverityFilter);
  const setSelectedAlert = useNidsStore((s) => s.setSelectedAlert);
  const clearError = useNidsStore((s) => s.clearError);
  const hydrateInitial = useNidsStore((s) => s.hydrateInitial);
  const connectWebSocket = useNidsStore((s) => s.connectWebSocket);
  const disconnectWebSocket = useNidsStore((s) => s.disconnectWebSocket);
  const setCaptureMode = useNidsStore((s) => s.setCaptureMode);
  const triggerSimulation = useNidsStore((s) => s.triggerSimulation);
  const clearStoredAlerts = useNidsStore((s) => s.clearStoredAlerts);
  const setPreviewStatusMode = useNidsStore((s) => s.setPreviewStatusMode);

  const healthQuery = useQuery({
    queryKey: ["live-monitor-health"],
    queryFn: fetchHealthStatus,
    refetchInterval: 10000,
    enabled: isFocused,
  });

  useEffect(() => {
    if (!authLoaded) return;
    if (authEnabled && !allowPublicViewer && !authenticated) return;
    void hydrateInitial();
    connectWebSocket();
    return () => {
      disconnectWebSocket();
    };
  }, [
    allowPublicViewer,
    authEnabled,
    authLoaded,
    authenticated,
    connectWebSocket,
    disconnectWebSocket,
    hydrateInitial,
  ]);

  const filteredAlerts = useMemo(() => {
    if (severityFilter === "ALL") return alerts;
    return alerts.filter((a) => a.severity === severityFilter);
  }, [alerts, severityFilter]);

  const filterCounts = useMemo(() => {
    const counts: Record<"ALL" | Severity, number> = {
      ALL: alerts.length,
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
    };
    for (const alert of alerts) {
      if (alert.severity in counts) {
        counts[alert.severity] += 1;
      }
    }
    return counts;
  }, [alerts]);

  const connInfo = healthQuery.data?.connection_info;

  const statusMeta = useMemo(() => {
    switch (connectionStatus) {
      case "connected": {
        const connType = connInfo?.connection_type;
        const connName = connInfo?.connection_name;
        const hasDetails = Boolean(connType && connType !== "Protected");
        const shortName =
          connName && connName.length > 22
            ? `${connName.slice(0, 21)}…`
            : connName;
        const label = hasDetails
          ? shortName
            ? `CONNECTED · ${connType!.toUpperCase()}: ${shortName}`
            : `CONNECTED · ${connType!.toUpperCase()}`
          : "CONNECTED · LIVE";
        const ConnIcon =
          connType === "Ethernet"
            ? Network
            : connType === "Localhost"
              ? Database
              : Wifi;
        return {
          label,
          text: "#6EE7B7",
          bg: "rgba(16, 185, 129, 0.16)",
          border: "rgba(16, 185, 129, 0.45)",
          dot: "#10B981",
          Icon: ConnIcon,
        };
      }
      case "connecting":
        return {
          label: "CONNECTING...",
          text: "#FCD34D",
          bg: "rgba(245, 158, 11, 0.16)",
          border: "rgba(245, 158, 11, 0.45)",
          dot: "#F59E0B",
          Icon: RefreshCw,
        };
      default:
        return {
          label: "DISCONNECTED",
          text: "#FCA5A5",
          bg: "rgba(239, 68, 68, 0.16)",
          border: "rgba(239, 68, 68, 0.45)",
          dot: "#EF4444",
          Icon: WifiOff,
        };
    }
  }, [connInfo?.connection_name, connInfo?.connection_type, connectionStatus]);

  const trafficSourceMeta = useMemo(() => {
    const liveActive = Boolean(healthQuery.data?.live_capture_active);
    const fallback = healthQuery.data?.fallback_reason;
    if (captureMode === "live" && liveActive) {
      return {
        label: "MONITORING LIVE",
        text: "#6EE7B7",
        bg: "rgba(16, 185, 129, 0.16)",
        border: "rgba(16, 185, 129, 0.45)",
        dot: "#10B981",
      };
    }
    if (activeScenario !== "stop" || captureMode === "simulator") {
      return {
        label: `TEST: ${activeScenario.toUpperCase()}`,
        text: "#67E8F9",
        bg: "rgba(6, 182, 212, 0.16)",
        border: "rgba(6, 182, 212, 0.45)",
        dot: "#22D3EE",
      };
    }
    if (fallback) {
      return {
        label: "DRIVER MISSING",
        text: "#FCD34D",
        bg: "rgba(245, 158, 11, 0.16)",
        border: "rgba(245, 158, 11, 0.45)",
        dot: "#F59E0B",
      };
    }
    return {
      label: "PAUSED",
      text: "#CBD5E1",
      bg: "rgba(51, 65, 85, 0.45)",
      border: "#475569",
      dot: "#94A3B8",
    };
  }, [activeScenario, captureMode, healthQuery.data?.fallback_reason, healthQuery.data?.live_capture_active]);

  const headerElement = (
    <View className="gap-5 pb-3">
      {/* Unified Tactical Command Masthead */}
      <View
        style={SURFACE_CARD_STYLE}
        className="soc-glass overflow-hidden rounded-2xl border"
      >
        <View className="flex-row flex-wrap items-center justify-between gap-3 px-4 py-3.5">
          <Pressable
            onPress={() => setShowSystemDrawer((prev) => !prev)}
            accessibilityRole="button"
            accessibilityState={{ expanded: showSystemDrawer }}
            accessibilityLabel="Toggle live backend telemetry diagnostics"
            className="flex-row items-center gap-3.5 rounded-xl border border-transparent pr-2"
          >
            <View
              className="h-14 w-14 items-center justify-center overflow-hidden rounded-xl border border-[#22D3EE]/60"
              style={{ backgroundColor: "#020408" }}
            >
              {isFocused ? (
                <ElectricLogo
                  src={NIDS_LOGO_SVG}
                  color="#cffafe"
                  glowColor="#06b6d4"
                  scale={0.72}
                  intensity={1.05}
                  glow={1.1}
                  thickness={1.4}
                  strands={4}
                  bend={0.55}
                  crackle={1.35}
                  arcs={1}
                  flicker={0.5}
                  fill={0.14}
                  speed={2.4}
                  interactive={true}
                />
              ) : (
                <ShieldExclamationPoint size={22} color="#67E8F9" />
              )}
            </View>
            <View>
              <View className="flex-row items-center gap-2">
                <Text className="text-[22px] font-black tracking-wide text-[#F8FAFC]">
                  NIDS SENTINEL
                </Text>
                {showSystemDrawer ? (
                  <ChevronUp size={16} color="#67E8F9" />
                ) : (
                  <ChevronDown size={16} color="#CBD5E1" />
                )}
              </View>
              <Text className="mt-0.5 text-[13px] font-medium text-[#CBD5E1]">
                Real-time network protection &amp; threat alerts
              </Text>
            </View>
          </Pressable>

          <View className="flex-row flex-wrap items-center gap-2.5">
            <Pressable
              onPress={() => {
                void hydrateInitial();
                void healthQuery.refetch();
                connectWebSocket();
              }}
              accessibilityRole="button"
              accessibilityLabel={`Telemetry stream status: ${statusMeta.label}. Tap to resync stream.`}
              className="min-h-[38px] flex-row items-center gap-2 rounded-xl border px-3.5 py-1.5"
              style={{
                backgroundColor: statusMeta.bg,
                borderColor: statusMeta.border,
              }}
            >
              <View
                className="h-2.5 w-2.5 rounded-full"
                style={{ backgroundColor: statusMeta.dot }}
              />
              <statusMeta.Icon size={14} color={statusMeta.text} />
              {connectionStatus === "disconnected" ? (
                <GlitchText
                  mode="rgb"
                  trigger="always"
                  speed={0.8}
                  intensity={0.45}
                  offset={4}
                  fontSize={12}
                  fontWeight={700}
                  color={statusMeta.text}
                  shadowColors={["#ef4444", "#06b6d4"]}
                  style={{ letterSpacing: "0.05em" }}
                >
                  {statusMeta.label}
                </GlitchText>
              ) : (
                <Text
                  className="text-xs font-bold tracking-wider"
                  style={{ color: statusMeta.text }}
                >
                  {statusMeta.label}
                </Text>
              )}
            </Pressable>

            <Pressable
              onPress={() => setShowSystemDrawer((prev) => !prev)}
              accessibilityRole="button"
              accessibilityLabel={`Traffic capture status: ${trafficSourceMeta.label}`}
              className="min-h-[38px] flex-row items-center gap-2 rounded-xl border px-3.5 py-1.5"
              style={{
                backgroundColor: trafficSourceMeta.bg,
                borderColor: trafficSourceMeta.border,
              }}
            >
              <View
                className="h-2.5 w-2.5 rounded-full"
                style={{ backgroundColor: trafficSourceMeta.dot }}
              />
              <Radio size={14} color={trafficSourceMeta.text} />
              <Text
                className="text-xs font-bold tracking-wider"
                style={{ color: trafficSourceMeta.text }}
              >
                {trafficSourceMeta.label}
              </Text>
            </Pressable>

            {authEnabled ? (
              authenticated ? (
                <Pressable
                  onPress={() => void signOut()}
                  accessibilityRole="button"
                  accessibilityLabel={`Signed in as ${userRole}. Tap to sign out.`}
                  style={SURFACE_NESTED_STYLE}
                  className="min-h-[38px] flex-row items-center gap-1.5 rounded-xl border px-3.5 py-1.5"
                >
                  <ShieldCheck size={14} color="#6EE7B7" />
                  <Text className="text-xs font-bold uppercase text-[#6EE7B7]">
                    {userRole}
                  </Text>
                  <LogOut size={13} color="#CBD5E1" />
                </Pressable>
              ) : (
                <Pressable
                  onPress={openLoginModal}
                  accessibilityRole="button"
                  accessibilityLabel="Sign in as admin to unlock controls"
                  style={SURFACE_NESTED_STYLE}
                  className="min-h-[38px] flex-row items-center gap-1.5 rounded-xl border px-3.5 py-1.5"
                >
                  <Lock size={13} color="#FBBF24" />
                  <Text className="text-xs font-bold text-[#FBBF24]">
                    Viewer · Admin Sign In
                  </Text>
                  <LogIn size={13} color="#67E8F9" />
                </Pressable>
              )
            ) : null}

            {connectionStatus === "disconnected" ? (
              <Pressable
                onPress={() => {
                  void hydrateInitial();
                  connectWebSocket();
                }}
                accessibilityRole="button"
                accessibilityLabel="Reconnect telemetry WebSocket"
                style={SURFACE_NESTED_STYLE}
                className="min-h-[38px] flex-row items-center gap-1.5 rounded-xl border px-3.5 py-1.5"
              >
                <RefreshCw size={13} color="#67E8F9" />
                <Text className="text-xs font-bold text-[#67E8F9]">
                  Reconnect
                </Text>
              </Pressable>
            ) : null}
          </View>
        </View>

        {/* Connected Network, Server & Firewall Strip */}
        {connInfo ? (
          <Pressable
            onPress={() => setShowSystemDrawer((prev) => !prev)}
            accessibilityRole="button"
            accessibilityLabel="Inspect connected Wi-Fi, Ethernet, server, and firewall details"
            className="flex-row flex-wrap items-center gap-2 border-t border-[#1E293B] bg-[#060912]/70 px-4 py-2.5"
          >
            <View className="flex-row items-center gap-1.5 rounded-lg border border-[#334155]/80 bg-[#0F172A]/85 px-2.5 py-1">
              <View
                className="h-2 w-2 rounded-full"
                style={{
                  backgroundColor: connInfo.wifi_connected ? "#10B981" : "#64748B",
                }}
              />
              <Wifi
                size={12}
                color={connInfo.wifi_connected ? "#6EE7B7" : "#94A3B8"}
              />
              <Text
                className="text-xs font-semibold"
                style={{
                  color: connInfo.wifi_connected ? "#E2E8F0" : "#94A3B8",
                }}
              >
                Wi-Fi:{" "}
                <Text
                  className="font-bold"
                  style={{
                    color: connInfo.wifi_connected ? "#6EE7B7" : "#94A3B8",
                  }}
                >
                  {connInfo.wifi_connected
                    ? `${connInfo.wifi_name || "Connected"}${connInfo.wifi_band ? ` (${connInfo.wifi_band})` : ""}`
                    : "Not connected"}
                </Text>
              </Text>
            </View>

            <View className="flex-row items-center gap-1.5 rounded-lg border border-[#334155]/80 bg-[#0F172A]/85 px-2.5 py-1">
              <View
                className="h-2 w-2 rounded-full"
                style={{
                  backgroundColor: connInfo.ethernet_connected
                    ? "#10B981"
                    : "#64748B",
                }}
              />
              <Network
                size={12}
                color={connInfo.ethernet_connected ? "#6EE7B7" : "#94A3B8"}
              />
              <Text
                className="text-xs font-semibold"
                style={{
                  color: connInfo.ethernet_connected ? "#E2E8F0" : "#94A3B8",
                }}
              >
                Ethernet:{" "}
                <Text
                  className="font-bold"
                  style={{
                    color: connInfo.ethernet_connected ? "#6EE7B7" : "#94A3B8",
                  }}
                >
                  {connInfo.ethernet_connected
                    ? connInfo.ethernet_name || "Connected"
                    : "Unplugged"}
                </Text>
              </Text>
            </View>

            {connInfo.adapters
              .filter(
                (a) =>
                  a.status === "connected" &&
                  a.kind !== "Wi-Fi" &&
                  a.kind !== "Ethernet"
              )
              .map((extra) => (
                <View
                  key={`${extra.kind}-${extra.name}`}
                  className="flex-row items-center gap-1.5 rounded-lg border border-[#334155]/80 bg-[#0F172A]/85 px-2.5 py-1"
                >
                  <View className="h-2 w-2 rounded-full bg-[#10B981]" />
                  <Text className="text-xs font-semibold text-[#E2E8F0]">
                    {extra.kind}:{" "}
                    <Text className="font-bold text-[#6EE7B7]">
                      {extra.detail || extra.name}
                    </Text>
                  </Text>
                </View>
              ))}

            <View className="flex-row items-center gap-1.5 rounded-lg border border-[#334155]/80 bg-[#0F172A]/85 px-2.5 py-1">
              <Database size={12} color="#67E8F9" />
              <Text className="text-xs font-semibold text-[#E2E8F0]">
                Server:{" "}
                <Text className="font-bold text-[#67E8F9]">
                  {connInfo.server_name}
                  {connInfo.server_endpoint ? ` (${connInfo.server_endpoint})` : ""}
                </Text>
              </Text>
            </View>

            <View className="flex-row items-center gap-1.5 rounded-lg border border-[#334155]/80 bg-[#0F172A]/85 px-2.5 py-1">
              {connInfo.firewall_active === false ? (
                <ShieldExclamationPoint size={12} color="#FCD34D" />
              ) : (
                <ShieldCheck
                  size={12}
                  color={connInfo.firewall_active === true ? "#6EE7B7" : "#CBD5E1"}
                />
              )}
              <Text className="text-xs font-semibold text-[#E2E8F0]">
                Firewall:{" "}
                <Text
                  className="font-bold"
                  style={{
                    color:
                      connInfo.firewall_active === true
                        ? "#6EE7B7"
                        : connInfo.firewall_active === false
                          ? "#FCD34D"
                          : "#CBD5E1",
                  }}
                >
                  {connInfo.firewall_status}
                </Text>
                {connInfo.firewall_name ? ` (${connInfo.firewall_name})` : ""}
              </Text>
            </View>
          </Pressable>
        ) : null}

        {/* Integrated Expandable Diagnostics Strip + Site Status Previews */}
        {showSystemDrawer ? (
          <View className="gap-2.5 border-t border-[#334155] bg-[#060912]/90 px-4 py-3">
            <View className="flex-row flex-wrap items-center justify-between gap-2.5">
              <View className="flex-row flex-wrap items-center gap-2">
                <Cpu size={15} color="#67E8F9" />
                <Text className="text-xs font-bold text-[#F8FAFC]">
                  System Status:
                </Text>
                <Text className="font-mono text-xs font-bold text-[#6EE7B7]">
                  {healthQuery.data?.models_loaded ? "AI Models Ready" : "Loading AI Models"}
                </Text>
                <Text className="font-mono text-xs text-[#CBD5E1]">
                  · Mode: {(healthQuery.data?.mode ?? captureMode).toUpperCase()} · {alerts.length} recent alerts
                </Text>
              </View>
              <Pressable
                onPress={() => {
                  void hydrateInitial();
                  void healthQuery.refetch();
                }}
                accessibilityRole="button"
                accessibilityLabel="Sync dashboard state with FastAPI backend"
                style={SURFACE_NESTED_STYLE}
                className="min-h-[32px] flex-row items-center gap-1.5 rounded-lg border px-2.5 py-1"
              >
                <RefreshCw size={12} color="#67E8F9" />
                <Text className="text-xs font-bold text-[#67E8F9]">
                  Refresh
                </Text>
              </Pressable>
            </View>

            {connInfo ? (
              <View className="gap-2 border-t border-[#1E293B] pt-2.5">
                <Text className="text-xs font-bold text-[#CBD5E1]">
                  Network &amp; Security Connections · Device IP: {connInfo.local_ip} · {connInfo.firewall_detail}
                </Text>
                {connInfo.adapters.length > 0 ? (
                  <View className="flex-row flex-wrap gap-2">
                    {connInfo.adapters.map((adapter) => {
                      const active = adapter.status === "connected";
                      return (
                        <View
                          key={`${adapter.kind}-${adapter.name}`}
                          style={SURFACE_NESTED_STYLE}
                          className="rounded-lg border px-2.5 py-1.5"
                        >
                          <Text className="text-xs font-bold text-[#F8FAFC]">
                            {adapter.name} ({adapter.kind}) ·{" "}
                            <Text style={{ color: active ? "#6EE7B7" : "#94A3B8" }}>
                              {active ? "Connected" : "Disconnected"}
                            </Text>
                          </Text>
                          <Text className="text-[11px] text-[#CBD5E1]">
                            {adapter.detail}
                            {adapter.ip ? ` · IP ${adapter.ip}` : ""}
                          </Text>
                        </View>
                      );
                    })}
                  </View>
                ) : null}
              </View>
            ) : null}

            <View className="flex-row flex-wrap items-center gap-2 border-t border-[#1E293B] pt-2.5">
              <Text className="text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
                Preview Status Screens:
              </Text>
              {([
                { id: "offline", label: "Offline" },
                { id: "maintenance", label: "Maintenance" },
                { id: "degraded", label: "Degraded" },
                { id: "critical_error", label: "Critical Error" },
              ] as const).map((item) => (
                <Pressable
                  key={item.id}
                  onPress={() => setPreviewStatusMode(item.id)}
                  accessibilityRole="button"
                  accessibilityLabel={`Preview full-site ${item.label} status screen`}
                  style={SURFACE_NESTED_STYLE}
                  className="rounded-lg border px-2.5 py-1"
                >
                  <Text className="text-xs font-bold text-[#67E8F9]">
                    {item.label}
                  </Text>
                </Pressable>
              ))}
            </View>
          </View>
        ) : null}
      </View>

      {/* Error Alert Banner */}
      {lastError ? (
        <View className="flex-row items-center justify-between gap-2 rounded-2xl border border-[#EF4444]/60 bg-[#EF4444]/15 px-4 py-3">
          <View className="flex-1 gap-0.5">
            <GlitchText
              mode="slices"
              trigger="always"
              speed={0.8}
              intensity={0.45}
              offset={5}
              fontSize={12}
              fontWeight={800}
              color="#FCA5A5"
              shadowColors={["#ef4444", "#06b6d4"]}
              style={{ letterSpacing: "0.06em" }}
            >
              SYSTEM ERROR
            </GlitchText>
            <Text className="text-[13px] font-medium text-[#FCA5A5]">
              {lastError}
            </Text>
          </View>
          <Pressable
            onPress={clearError}
            accessibilityRole="button"
            accessibilityLabel="Dismiss error message"
            className="min-h-[36px] min-w-[36px] items-center justify-center rounded-lg"
          >
            <X size={16} color="#FCA5A5" />
          </Pressable>
        </View>
      ) : null}

      {/* Unified Telemetry KPI Ribbon + Severity Spectrum */}
      <SeverityCards
        stats={stats}
        activeFilter={severityFilter}
        onFilterSeverity={setSeverityFilter}
        onInspectFlagged={() => {
          if (alerts.length > 0) {
            setSelectedAlert(alerts[0]);
          }
        }}
      />

      {/* Asymmetric Command Bento: Live Capture Engine + Real-Time Throughput Chart */}
      <View className="flex-row flex-wrap items-stretch gap-4">
        <View style={{ flex: 1.55, minWidth: 320 }}>
          <ThroughputChart data={throughputHistory} stats={stats} />
        </View>
        <View style={{ flex: 1, minWidth: 290 }}>
          <LiveCaptureControls
            captureMode={captureMode}
            activeScenario={activeScenario}
            liveCaptureActive={Boolean(healthQuery.data?.live_capture_active)}
            fallbackReason={healthQuery.data?.fallback_reason ?? null}
            isPending={isCommandPending}
            alertCount={alerts.length}
            isReadOnly={authEnabled && userRole !== "admin"}
            allowLiveCapture={allowLiveCapture}
            onRequireAuth={openLoginModal}
            onChangeMode={setCaptureMode}
            onSimulate={(scenario) => void triggerSimulation(scenario)}
            onPcapReplayed={() => void hydrateInitial()}
            onClearAlerts={() => void clearStoredAlerts()}
          />
        </View>
      </View>

      {/* Interactive Attack Family Breakdown & Top Flagged Hosts */}
      <AttackBreakdownCard
        alerts={alerts}
        stats={stats}
        onSelectAlert={setSelectedAlert}
      />

      {/* Live Alert Feed Header & Filter Bar */}
      <View className="mt-1 gap-3">
        <View className="flex-row items-center justify-between">
          <Text className="text-base font-bold text-[#F8FAFC]">
            Recent Threat Alerts
          </Text>
          <Text className="text-[13px] font-semibold text-[#CBD5E1]">
            Showing {filteredAlerts.length} of {alerts.length} recent
          </Text>
        </View>

        <View className="flex-row flex-wrap gap-2">
          {FILTER_OPTIONS.map((option) => {
            const isSelected = severityFilter === option;
            const visual =
              option === "ALL" ? null : SEVERITY_CONFIG[option];
            const Icon = visual?.icon;

            return (
              <Pressable
                key={option}
                onPress={() => setSeverityFilter(option)}
                accessibilityRole="button"
                accessibilityState={{ selected: isSelected }}
                accessibilityLabel={`Filter live alerts by ${option}`}
                className="min-h-[38px] flex-row items-center gap-1.5 rounded-xl border px-3.5 py-1.5"
                style={{
                  backgroundColor: isSelected
                    ? visual?.bg ?? "rgba(6, 182, 212, 0.22)"
                    : SOC_COLORS.bgSurfaceGlass,
                  borderColor: isSelected
                    ? visual?.accent ?? SOC_COLORS.borderActiveCyan
                    : SOC_COLORS.borderSubtle,
                }}
              >
                {Icon ? (
                  <Icon
                    size={14}
                    color={isSelected ? visual?.text : "#CBD5E1"}
                  />
                ) : null}
                <Text
                  className="text-xs font-bold tracking-wide"
                  style={{
                    color: isSelected
                      ? visual?.text ?? "#67E8F9"
                      : "#E2E8F0",
                  }}
                >
                  {option}
                </Text>
                <Text
                  style={{ fontVariant: ["tabular-nums"] }}
                  className="text-xs font-semibold text-[#CBD5E1]"
                >
                  ({filterCounts[option]})
                </Text>
              </Pressable>
            );
          })}
        </View>
      </View>
    </View>
  );

  const renderEmpty = () => (
    <Pressable
      onPress={() => {
        if (severityFilter !== "ALL") {
          setSeverityFilter("ALL");
        } else {
          void hydrateInitial();
        }
      }}
      accessibilityRole="button"
      accessibilityLabel="Refresh or reset live feed view"
      style={SURFACE_CARD_STYLE}
      className="items-center justify-center rounded-2xl border border-dashed px-6 py-10"
    >
      <ShieldCheck size={30} color="#6EE7B7" />
      <Text className="mt-3 text-[15px] font-bold text-[#F8FAFC]">
        {severityFilter === "ALL"
          ? "No Threats Detected Yet"
          : `No ${severityFilter} Alerts Found`}
      </Text>
      <Text className="mt-1.5 max-w-[540px] text-center text-[13px] leading-5 text-[#CBD5E1]">
        {severityFilter === "ALL"
          ? "Watching your network in real time for suspicious activity. Everything looks safe right now. Tap to refresh."
          : `No ${severityFilter} alerts right now. Tap to show all alert levels.`}
      </Text>
    </Pressable>
  );

  return (
    <SafeAreaView
      edges={["top"]}
      pointerEvents={isFocused ? "auto" : "none"}
      style={{
        flex: 1,
        backgroundColor: "transparent",
        display: isFocused ? "flex" : "none",
      }}
      className="flex-1"
    >
      <FlatList<AlertItem>
        data={filteredAlerts}
        keyExtractor={(item) => item.id}
        renderItem={({ item }) => (
          <AlertFeedItem alert={item} onPress={setSelectedAlert} />
        )}
        ListHeaderComponent={headerElement}
        ListEmptyComponent={renderEmpty}
        contentContainerStyle={{
          paddingHorizontal: 16,
          paddingTop: 12,
          paddingBottom: 28,
          maxWidth: 1280,
          width: "100%",
          alignSelf: "center",
        }}
        initialNumToRender={12}
        maxToRenderPerBatch={15}
        windowSize={7}
      />

      <AlertDetailSheet
        alert={selectedAlert}
        onClose={() => setSelectedAlert(null)}
        onAlertUpdated={(updated) => {
          setSelectedAlert(updated);
          void hydrateInitial();
        }}
      />
    </SafeAreaView>
  );
}
