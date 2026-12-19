import React from "react";
import { Pressable, Text, View } from "react-native";
import { ChevronRight, Clock, Shield } from "lucide-react-native";
import { formatPercent, formatTimestamp } from "@/lib/format";
import { getSeverityVisual } from "@/lib/severity";
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import type { AlertItem } from "@/types/nids";

const FAMILY_LABELS: Record<string, string> = {
  DoS: "Flood Attack (DoS)",
  Probe: "Port Scan (Probe)",
  R2L: "Login / Web Attack (R2L)",
  U2R: "Admin Takeover (U2R)",
  Anomaly: "Unusual Behavior",
  Normal: "Safe Traffic",
};

interface AlertFeedItemProps {
  alert: AlertItem;
  onPress: (alert: AlertItem) => void;
}

export const AlertFeedItem = React.memo(function AlertFeedItem({
  alert,
  onPress,
}: AlertFeedItemProps) {
  const visual = getSeverityVisual(alert.severity);
  const SeverityIcon = visual.icon;

  return (
    <Pressable
      onPress={() => onPress(alert)}
      accessibilityRole="button"
      accessibilityLabel={`${visual.label} alert from ${alert.src_ip}:${alert.src_port} to ${alert.dst_ip}:${alert.dst_port}, ${alert.attack_family}, confidence ${formatPercent(alert.ml_confidence)}`}
      style={{
        ...SURFACE_CARD_STYLE,
        borderLeftWidth: 3.5,
        borderLeftColor: visual.accent,
      }}
      className="soc-glass mb-3 min-h-[76px] rounded-2xl border p-4 active:bg-[#131C31]"
    >
      {/* Top Row: Severity Badge, Timestamp, Confidence */}
      <View className="flex-row flex-wrap items-center justify-between gap-2">
        <View className="flex-row items-center gap-2.5">
          <View
            className="flex-row items-center gap-1.5 rounded-md border px-2.5 py-0.5"
            style={{
              backgroundColor: visual.bg,
              borderColor: visual.border,
            }}
          >
            <SeverityIcon size={13} color={visual.text} />
            <Text
              className="text-xs font-bold tracking-wide"
              style={{ color: visual.text }}
            >
              {visual.label}
            </Text>
          </View>

          <View className="flex-row items-center gap-1.5">
            <Clock size={13} color="#CBD5E1" />
            <Text className="font-mono text-xs font-medium text-[#CBD5E1]">
              {formatTimestamp(alert.timestamp)}
            </Text>
          </View>
        </View>

        <View className="flex-row items-center gap-2">
          <View
            style={SURFACE_NESTED_STYLE}
            className="rounded-lg border px-2.5 py-1"
          >
            <Text className="font-mono text-xs font-bold text-[#67E8F9]">
              Confidence {formatPercent(alert.ml_confidence)}
            </Text>
          </View>
          <ChevronRight size={17} color="#CBD5E1" />
        </View>
      </View>

      {/* Middle Row: 5-tuple endpoint flow & protocol/service */}
      <View className="mt-2.5 flex-row flex-wrap items-center justify-between gap-2">
        <Text className="font-mono text-[13px] font-bold text-[#F8FAFC]">
          {alert.src_ip}:{alert.src_port}{" "}
          <Text className="text-[#22D3EE]">-&gt;</Text> {alert.dst_ip}:
          {alert.dst_port}
        </Text>

        <View className="rounded-lg border border-[#334155] bg-[#1E293B] px-2.5 py-0.5">
          <Text className="text-xs font-bold uppercase text-[#E2E8F0]">
            {alert.protocol} / {alert.service || "unknown"}
          </Text>
        </View>
      </View>

      {/* Bottom Row: Attack family, ML prediction, rule triggered */}
      <View className="mt-2.5 flex-row flex-wrap items-center gap-2">
        <View
          style={{
            backgroundColor: SOC_COLORS.bgNested,
            borderColor: SOC_COLORS.borderSubtle,
          }}
          className="rounded-lg border px-2.5 py-0.5"
        >
          <Text className="text-xs font-semibold text-[#E2E8F0]">
            Type: {FAMILY_LABELS[alert.attack_family] || alert.attack_family}
          </Text>
        </View>

        <View
          style={{
            backgroundColor: SOC_COLORS.bgNested,
            borderColor: SOC_COLORS.borderSubtle,
          }}
          className="rounded-lg border px-2.5 py-0.5"
        >
          <Text className="text-xs font-medium text-[#CBD5E1]">
            AI Guess: {FAMILY_LABELS[alert.ml_prediction] || alert.ml_prediction}
          </Text>
        </View>

        {alert.rule_triggered ? (
          <View className="flex-row items-center gap-1 rounded-lg border border-[#F59E0B]/55 bg-[#F59E0B]/15 px-2.5 py-0.5">
            <Shield size={12} color="#FCD34D" />
            <Text className="text-xs font-bold text-[#FCD34D]">
              {alert.rule_triggered}
            </Text>
          </View>
        ) : null}

        {alert.sensor_id ? (
          <View className="rounded-lg border border-[#0E7490]/60 bg-[#083344]/60 px-2.5 py-0.5">
            <Text className="font-mono text-xs font-semibold text-[#67E8F9]">
              Sensor: {alert.sensor_id}
            </Text>
          </View>
        ) : null}
      </View>
    </Pressable>
  );
});
