import React from "react";
import { Image, Platform, Pressable, ScrollView, Text, View } from "react-native";
import { LinearGradient } from "expo-linear-gradient";
import {
  AlertTriangle,
  RefreshCw,
  ShieldAlert,
  ShieldOff,
  Wrench,
} from "lucide-react-native";
import GlitchText from "@/components/GlitchText";
import { getApiBaseUrl } from "@/lib/api";

export type SystemSiteStatus =
  | "offline"
  | "maintenance"
  | "degraded"
  | "critical_error";

interface SystemStatusScreenProps {
  status: SystemSiteStatus;
  detailMessage?: string | null;
  errorStack?: string | null;
  isPreview?: boolean;
  onRetry?: () => void;
  onAcknowledgeDegraded?: () => void;
  onExitPreview?: () => void;
}

const STATUS_ASSETS: Record<SystemSiteStatus, number> = {
  offline: require("../assets/images/status_offline.jpg"),
  maintenance: require("../assets/images/status_maintenance.jpg"),
  degraded: require("../assets/images/status_degraded.jpg"),
  critical_error: require("../assets/images/status_critical_error.jpg"),
};

const STATUS_META: Record<
  SystemSiteStatus,
  {
    code: string;
    title: string;
    subtitle: string;
    accent: string;
    bgBadge: string;
    borderBadge: string;
    useGlitch: boolean;
    Icon: React.ComponentType<{ size?: number; color?: string }>;
  }
> = {
  offline: {
    code: "HTTP 503 · CORE UNREACHABLE",
    title: "SYSTEM OFFLINE",
    subtitle:
      "The NIDS Sentinel detection engine and telemetry WebSocket are currently unreachable. Polling automatically for recovery.",
    accent: "#FCA5A5",
    bgBadge: "rgba(239, 68, 68, 0.18)",
    borderBadge: "rgba(239, 68, 68, 0.65)",
    useGlitch: true,
    Icon: ShieldOff,
  },
  maintenance: {
    code: "MAINTENANCE WINDOW · SAFEGUARDS ARMED",
    title: "SYSTEM UNDER MAINTENANCE",
    subtitle:
      "NIDS Sentinel is temporarily offline for model calibration, rule indexing, or storage maintenance. Telemetry ingestion resumes automatically once complete.",
    accent: "#FCD34D",
    bgBadge: "rgba(245, 158, 11, 0.18)",
    borderBadge: "rgba(245, 158, 11, 0.65)",
    useGlitch: false,
    Icon: Wrench,
  },
  degraded: {
    code: "PARTIAL SUBSYSTEM DEGRADATION",
    title: "DETECTION CORE DEGRADED",
    subtitle:
      "One or more ML/DL ensemble artifacts or live capture providers reported a degraded state. Signature fallback and audit views remain inspectable.",
    accent: "#67E8F9",
    bgBadge: "rgba(6, 182, 212, 0.18)",
    borderBadge: "rgba(6, 182, 212, 0.65)",
    useGlitch: false,
    Icon: AlertTriangle,
  },
  critical_error: {
    code: "FATAL RUNTIME EXCEPTION",
    title: "CRITICAL SYSTEM FAILURE",
    subtitle:
      "An unrecoverable runtime fault halted the NIDS command interface. Telemetry state has been isolated to preserve forensic integrity.",
    accent: "#FCA5A5",
    bgBadge: "rgba(239, 68, 68, 0.22)",
    borderBadge: "rgba(239, 68, 68, 0.80)",
    useGlitch: true,
    Icon: ShieldAlert,
  },
};

export function SystemStatusScreen({
  status,
  detailMessage,
  errorStack,
  isPreview = false,
  onRetry,
  onAcknowledgeDegraded,
  onExitPreview,
}: SystemStatusScreenProps) {
  const meta = STATUS_META[status];
  const Icon = meta.Icon;

  return (
    <View
      style={{
        position: Platform.OS === "web" ? ("fixed" as unknown as "absolute") : "absolute",
        top: 0,
        right: 0,
        bottom: 0,
        left: 0,
        zIndex: 9999,
        backgroundColor: "#020306",
      }}
    >
      {/* Full-viewport unique 3D status artwork */}
      <Image
        source={STATUS_ASSETS[status]}
        resizeMode="cover"
        style={{
          position: "absolute",
          top: 0,
          right: 0,
          bottom: 0,
          left: 0,
          width: "100%",
          height: "100%",
          opacity: 0.78,
        }}
        accessibilityLabel={`${meta.title} full-screen status visual`}
      />

      <LinearGradient
        colors={[
          "rgba(2, 3, 6, 0.45)",
          "rgba(2, 3, 6, 0.62)",
          "rgba(2, 3, 6, 0.96)",
        ]}
        locations={[0, 0.48, 1]}
        style={{
          flex: 1,
          justifyContent: "center",
          alignItems: "center",
          padding: 24,
        }}
      >
        <View
          style={{
            maxWidth: 680,
            width: "100%",
            backgroundColor: "rgba(7, 10, 18, 0.88)",
            borderColor: meta.borderBadge,
            borderTopColor: "rgba(255, 255, 255, 0.20)",
          }}
          className="soc-glass soc-card-3d rounded-3xl border p-7"
        >
          {/* Status Code Badge */}
          <View className="flex-row flex-wrap items-center justify-between gap-2">
            <View
              style={{
                backgroundColor: meta.bgBadge,
                borderColor: meta.borderBadge,
              }}
              className="flex-row items-center gap-2 rounded-full border px-3.5 py-1.5"
            >
              <Icon size={15} color={meta.accent} />
              <Text
                className="font-mono text-xs font-extrabold tracking-widest"
                style={{ color: meta.accent }}
              >
                {meta.code}
              </Text>
            </View>

            {isPreview ? (
              <View className="rounded-full border border-[#38BDF8]/60 bg-[#06B6D4]/20 px-3 py-1">
                <Text className="font-mono text-xs font-bold text-[#67E8F9]">
                  STATUS PREVIEW
                </Text>
              </View>
            ) : null}
          </View>

          {/* Primary Headline */}
          <View className="mt-5">
            {meta.useGlitch ? (
              <GlitchText
                mode="slices"
                trigger="always"
                speed={0.8}
                intensity={0.5}
                offset={6}
                fontSize={30}
                fontWeight={900}
                color={meta.accent}
                shadowColors={["#ef4444", "#22d3ee"]}
              >
                {meta.title}
              </GlitchText>
            ) : (
              <Text
                className="text-[30px] font-black tracking-wide"
                style={{ color: "#F8FAFC" }}
              >
                {meta.title}
              </Text>
            )}
          </View>

          <Text className="mt-3 text-[15px] leading-6 text-[#E2E8F0]">
            {meta.subtitle}
          </Text>

          {detailMessage ? (
            <View className="mt-4 rounded-xl border border-[#334155] bg-[#04070E]/90 p-3.5">
              <Text className="font-mono text-xs font-bold uppercase tracking-wider text-[#94A3B8]">
                Diagnostic Detail
              </Text>
              <Text className="mt-1 font-mono text-[13px] text-[#F8FAFC]">
                {detailMessage}
              </Text>
            </View>
          ) : null}

          {errorStack ? (
            <ScrollView
              style={{ maxHeight: 150 }}
              className="mt-3 rounded-xl border border-[#334155] bg-[#03050A] p-3"
            >
              <Text className="font-mono text-xs text-[#CBD5E1]">
                {errorStack}
              </Text>
            </ScrollView>
          ) : null}

          {/* Action Bar */}
          <View className="mt-6 flex-row flex-wrap items-center gap-3">
            {onRetry ? (
              <Pressable
                onPress={onRetry}
                accessibilityRole="button"
                accessibilityLabel="Retry system health connection"
                style={{
                  backgroundColor: meta.bgBadge,
                  borderColor: meta.accent,
                }}
                className="min-h-[42px] flex-row items-center gap-2 rounded-xl border px-4 py-2"
              >
                <RefreshCw size={15} color={meta.accent} />
                <Text
                  className="text-[13px] font-bold"
                  style={{ color: meta.accent }}
                >
                  Reconnect &amp; Verify
                </Text>
              </Pressable>
            ) : null}

            {status === "degraded" && onAcknowledgeDegraded ? (
              <Pressable
                onPress={onAcknowledgeDegraded}
                accessibilityRole="button"
                accessibilityLabel="Acknowledge degraded state and inspect UI"
                className="min-h-[42px] flex-row items-center gap-2 rounded-xl border border-[#475569] bg-[#0B1221] px-4 py-2"
              >
                <Text className="text-[13px] font-bold text-[#F8FAFC]">
                  Continue in Degraded Mode
                </Text>
              </Pressable>
            ) : null}

            {isPreview && onExitPreview ? (
              <Pressable
                onPress={onExitPreview}
                accessibilityRole="button"
                accessibilityLabel="Exit status screen preview"
                className="ml-auto min-h-[42px] flex-row items-center gap-2 rounded-xl border border-[#22D3EE] bg-[#06B6D4]/20 px-4 py-2"
              >
                <Text className="text-[13px] font-bold text-[#67E8F9]">
                  Exit Preview
                </Text>
              </Pressable>
            ) : null}
          </View>
          <Text className="mt-3 font-mono text-[11px] font-bold text-[#94A3B8]">
            API ENDPOINT: {getApiBaseUrl()}
          </Text>
        </View>
      </LinearGradient>
    </View>
  );
}
