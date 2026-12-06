import React from "react";
import { Image, Pressable, Text, View } from "react-native";
import { LinearGradient } from "expo-linear-gradient";
import { RefreshCw, ShieldAlert, Wrench } from "lucide-react-native";

export type SystemDisplayState = "offline" | "maintenance" | "degraded";

const STATE_VISUALS: Record<
  SystemDisplayState,
  {
    title: string;
    subtitle: string;
    badge: string;
    accent: string;
    textColor: string;
    image: number;
    Icon: typeof ShieldAlert;
  }
> = {
  offline: {
    title: "System Telemetry Down / Offline",
    subtitle:
      "FastAPI backend uplink could not be reached. Historical metrics and live packet ingestion are paused.",
    badge: "OFFLINE",
    accent: "#EF4444",
    textColor: "#FCA5A5",
    image: require("../assets/images/status_offline.jpg"),
    Icon: ShieldAlert,
  },
  maintenance: {
    title: "System Maintenance & Calibration",
    subtitle:
      "Detection weights, ring buffers, and persistence engine are undergoing scheduled maintenance.",
    badge: "MAINTENANCE",
    accent: "#F59E0B",
    textColor: "#FCD34D",
    image: require("../assets/images/status_maintenance.jpg"),
    Icon: Wrench,
  },
  degraded: {
    title: "System Degraded / Warm-Up Quarantine",
    subtitle:
      "Telemetry API responded with partial readiness or degraded ML inference availability.",
    badge: "DEGRADED",
    accent: "#C084FC",
    textColor: "#D8B4FE",
    image: require("../assets/images/status_degraded.jpg"),
    Icon: ShieldAlert,
  },
};

export function SystemStateCard({
  state,
  detail,
  onRetry,
}: {
  state: SystemDisplayState;
  detail?: string | null;
  onRetry?: () => void;
}) {
  const cfg = STATE_VISUALS[state];
  const Icon = cfg.Icon;

  return (
    <View
      className="soc-glass overflow-hidden rounded-2xl border"
      style={{
        minHeight: 220,
        borderColor: cfg.accent,
        backgroundColor: "#020306",
      }}
    >
      <Image
        source={cfg.image}
        resizeMode="cover"
        style={{
          position: "absolute",
          inset: 0,
          width: "100%",
          height: "100%",
        }}
        accessibilityLabel={cfg.title}
      />
      <LinearGradient
        colors={[
          "rgba(2, 3, 6, 0.14)",
          "rgba(2, 3, 6, 0.65)",
          "rgba(2, 3, 6, 0.96)",
        ]}
        locations={[0, 0.45, 1]}
        style={{
          flex: 1,
          justifyContent: "flex-end",
          padding: 18,
        }}
      >
        <View className="flex-row flex-wrap items-end justify-between gap-3">
          <View className="max-w-[680px]">
            <View
              className="mb-2 flex-row items-center gap-1.5 self-start rounded-full border px-3 py-1"
              style={{
                backgroundColor: "rgba(2, 3, 6, 0.85)",
                borderColor: cfg.accent,
              }}
            >
              <Icon size={13} color={cfg.textColor} />
              <Text
                className="text-xs font-extrabold uppercase tracking-wider"
                style={{ color: cfg.textColor }}
              >
                {cfg.badge}
              </Text>
            </View>
            <Text className="text-lg font-black text-[#F8FAFC]">
              {cfg.title}
            </Text>
            <Text className="mt-1 text-[13px] leading-5 text-[#E2E8F0]">
              {detail || cfg.subtitle}
            </Text>
          </View>

          {onRetry ? (
            <Pressable
              onPress={onRetry}
              accessibilityRole="button"
              accessibilityLabel="Retry backend connection"
              className="min-h-[38px] flex-row items-center gap-1.5 rounded-xl border px-3.5 py-2"
              style={{
                backgroundColor: "rgba(6, 10, 19, 0.92)",
                borderColor: cfg.accent,
              }}
            >
              <RefreshCw size={14} color={cfg.textColor} />
              <Text
                className="text-xs font-bold"
                style={{ color: cfg.textColor }}
              >
                Retry Connection
              </Text>
            </Pressable>
          ) : null}
        </View>
      </LinearGradient>
    </View>
  );
}
