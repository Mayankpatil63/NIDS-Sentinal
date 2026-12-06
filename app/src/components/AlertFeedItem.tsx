import React from "react";
import { Pressable, Text, View } from "react-native";
import { ChevronRight, Clock, Shield } from "lucide-react-native";
import { formatPercent, formatTimestamp } from "@/lib/format";
import { getSeverityVisual } from "@/lib/severity";
import type { AlertItem } from "@/types/nids";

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
        backgroundColor: "rgba(8, 12, 22, 0.90)",
        borderLeftWidth: 3,
        borderLeftColor: visual.accent,
        borderTopColor: "rgba(255, 255, 255, 0.08)",
      }}
      className="mb-2.5 min-h-[68px] rounded-2xl border border-[#1E293B] p-3.5 active:bg-[#131D33]"
    >
      {/* Top Row: Severity Badge, Timestamp, Confidence */}
      <View className="flex-row flex-wrap items-center justify-between gap-2">
        <View className="flex-row items-center gap-2">
          <View
            className="flex-row items-center gap-1 rounded-md border px-2 py-0.5"
            style={{
              backgroundColor: visual.bg,
              borderColor: visual.border,
            }}
          >
            <SeverityIcon size={12} color={visual.text} />
            <Text
              className="text-[11px] font-bold tracking-wide"
              style={{ color: visual.text }}
            >
              {visual.label}
            </Text>
          </View>

          <View className="flex-row items-center gap-1">
            <Clock size={12} color="#9CA3AF" />
            <Text className="font-mono text-xs text-[#9CA3AF]">
              {formatTimestamp(alert.timestamp)}
            </Text>
          </View>
        </View>

        <View className="flex-row items-center gap-2">
          <View className="rounded-md border border-[#1F2937] bg-[#090D16] px-2 py-0.5">
            <Text className="text-xs font-semibold text-[#67E8F9]">
              Conf {formatPercent(alert.ml_confidence)}
            </Text>
          </View>
          <ChevronRight size={16} color="#9CA3AF" />
        </View>
      </View>

      {/* Middle Row: 5-tuple endpoint flow & protocol/service */}
      <View className="mt-2 flex-row flex-wrap items-center justify-between gap-2">
        <Text className="font-mono text-xs font-semibold text-[#F9FAFB]">
          {alert.src_ip}:{alert.src_port}{" "}
          <Text className="text-[#06B6D4]">-&gt;</Text> {alert.dst_ip}:
          {alert.dst_port}
        </Text>

        <View className="rounded-md bg-[#1F2937] px-2 py-0.5">
          <Text className="text-[11px] font-semibold uppercase text-[#D1D5DB]">
            {alert.protocol} / {alert.service || "unknown"}
          </Text>
        </View>
      </View>

      {/* Bottom Row: Attack family, ML prediction, rule triggered */}
      <View className="mt-2 flex-row flex-wrap items-center gap-1.5">
        <View className="rounded-md border border-[#1F2937] bg-[#090D16] px-2 py-0.5">
          <Text className="text-[11px] font-medium text-[#D1D5DB]">
            Family: {alert.attack_family}
          </Text>
        </View>

        <View className="rounded-md border border-[#1F2937] bg-[#090D16] px-2 py-0.5">
          <Text className="text-[11px] font-medium text-[#9CA3AF]">
            ML: {alert.ml_prediction}
          </Text>
        </View>

        {alert.rule_triggered ? (
          <View className="flex-row items-center gap-1 rounded-md border border-[#F59E0B]/35 bg-[#F59E0B]/10 px-2 py-0.5">
            <Shield size={11} color="#FCD34D" />
            <Text className="text-[11px] font-semibold text-[#FCD34D]">
              {alert.rule_triggered}
            </Text>
          </View>
        ) : null}
      </View>
    </Pressable>
  );
});
