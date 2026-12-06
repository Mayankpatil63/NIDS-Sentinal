import React, { useEffect, useRef, useState } from "react";
import { Animated, Easing, Pressable, Text, View, useWindowDimensions } from "react-native";
import {
  BrainCircuit,
  Check,
  ChevronDown,
  ChevronUp,
  Network,
  Radar,
  ShieldCheck,
  ShieldExclamationPoint,
} from "lucide-react-native";
import { formatBytesPerSec, formatCompactNumber, formatPercent } from "@/lib/format";
import { SEVERITY_CONFIG, SEVERITY_ORDER } from "@/lib/severity";
import { SOC_COLORS, SURFACE_CARD_STYLE } from "@/lib/theme";
import type { Severity, TrafficStat } from "@/types/nids";

interface SeverityCardsProps {
  stats: TrafficStat | null;
  activeFilter?: "ALL" | Severity;
  onFilterSeverity?: (severity: "ALL" | Severity) => void;
  onInspectFlagged?: () => void;
}

export function SeverityCards({
  stats,
  activeFilter = "ALL",
  onFilterSeverity,
  onInspectFlagged,
}: SeverityCardsProps) {
  const { width } = useWindowDimensions();
  const isWide = width >= 900;
  const [expandedCard, setExpandedCard] = useState<string | null>(null);

  const totalPackets = stats?.total_packets ?? 0;
  const activeThreats = stats?.active_threats ?? 0;
  const flaggedIps = stats?.flagged_ips ?? 0;
  const avgConfidence = stats?.avg_model_confidence ?? 0;
  const severityCounts: Record<Severity, number> = stats?.severity_counts ?? {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };

  const hasThreats = activeThreats > 0;
  const pulseScale = useRef(new Animated.Value(1)).current;
  const pulseOpacity = useRef(new Animated.Value(0.9)).current;

  useEffect(() => {
    if (!hasThreats) {
      pulseScale.setValue(1);
      pulseOpacity.setValue(0.9);
      return;
    }

    const anim = Animated.loop(
      Animated.parallel([
        Animated.sequence([
          Animated.timing(pulseScale, {
            toValue: 1.45,
            duration: 900,
            easing: Easing.inOut(Easing.ease),
            useNativeDriver: false,
          }),
          Animated.timing(pulseScale, {
            toValue: 1,
            duration: 900,
            easing: Easing.inOut(Easing.ease),
            useNativeDriver: false,
          }),
        ]),
        Animated.sequence([
          Animated.timing(pulseOpacity, {
            toValue: 0.25,
            duration: 900,
            easing: Easing.inOut(Easing.ease),
            useNativeDriver: false,
          }),
          Animated.timing(pulseOpacity, {
            toValue: 0.9,
            duration: 900,
            easing: Easing.inOut(Easing.ease),
            useNativeDriver: false,
          }),
        ]),
      ])
    );
    anim.start();
    return () => anim.stop();
  }, [hasThreats, pulseOpacity, pulseScale]);

  const pulseStyle = {
    transform: [{ scale: pulseScale }],
    opacity: pulseOpacity,
  };

  const cardWidthStyle = { width: (isWide ? "24%" : "48.8%") as `${number}%` };

  const toggleCard = (id: string) => {
    setExpandedCard((prev) => (prev === id ? null : id));
  };

  const isCriticalFiltered = activeFilter === "CRITICAL";

  return (
    <View className="gap-4">
      {/* 4 High-Contrast Interactive KPI Cards */}
      <View className="flex-row flex-wrap justify-between gap-y-3">
        {/* Card 1: Total Packets */}
        <Pressable
          onPress={() => toggleCard("packets")}
          accessibilityRole="button"
          accessibilityState={{ expanded: expandedCard === "packets" }}
          accessibilityLabel={`Total packets analyzed: ${totalPackets}. Tap to toggle rate breakdown.`}
          style={[
            cardWidthStyle,
            SURFACE_CARD_STYLE,
            expandedCard === "packets"
              ? { borderColor: SOC_COLORS.borderActiveCyan }
              : null,
          ]}
          className="rounded-2xl border p-4"
        >
          <View className="flex-row items-center justify-between">
            <Text className="text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
              Total Packets
            </Text>
            <View className="h-9 w-9 items-center justify-center rounded-lg bg-[#06B6D4]/20 border border-[#06B6D4]/40">
              <Network size={18} color="#67E8F9" />
            </View>
          </View>
          <Text
            style={{ fontVariant: ["tabular-nums"] }}
            className="mt-2.5 text-[28px] font-black leading-tight text-[#F8FAFC]"
          >
            {formatCompactNumber(totalPackets)}
          </Text>
          <View className="mt-1.5 flex-row items-center justify-between">
            <Text className="text-[13px] font-semibold text-[#67E8F9]">
              {Math.round(stats?.packets_per_sec ?? 0)} pkt/s current
            </Text>
            {expandedCard === "packets" ? (
              <ChevronUp size={15} color="#67E8F9" />
            ) : (
              <ChevronDown size={15} color="#CBD5E1" />
            )}
          </View>
          {expandedCard === "packets" ? (
            <View className="mt-3 border-t border-[#334155] pt-2.5">
              <Text className="font-mono text-xs text-[#E2E8F0]">
                Bandwidth: {formatBytesPerSec(stats?.bytes_per_sec ?? 0)}
              </Text>
              <Text className="mt-1 font-mono text-xs text-[#CBD5E1]">
                Mode: {(stats?.capture_mode ?? "idle").toUpperCase()} · 10s flow window
              </Text>
            </View>
          ) : null}
        </Pressable>

        {/* Card 2: Active Threats */}
        <Pressable
          onPress={() => {
            if (onFilterSeverity) {
              onFilterSeverity(isCriticalFiltered ? "ALL" : "CRITICAL");
            } else {
              toggleCard("threats");
            }
          }}
          accessibilityRole="button"
          accessibilityState={{ selected: isCriticalFiltered }}
          accessibilityLabel={`Active threats detected: ${activeThreats}. Tap to filter critical alerts.`}
          style={[
            cardWidthStyle,
            SURFACE_CARD_STYLE,
            hasThreats
              ? { borderColor: "rgba(239, 68, 68, 0.65)" }
              : null,
            isCriticalFiltered
              ? { borderColor: SOC_COLORS.borderActiveCrimson, borderWidth: 1.5 }
              : null,
          ]}
          className="rounded-2xl border p-4"
        >
          <View className="flex-row items-center justify-between">
            <View className="flex-row items-center gap-2">
              <Text className="text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
                Active Threats
              </Text>
              <View className="relative h-2.5 w-2.5 items-center justify-center">
                {hasThreats ? (
                  <Animated.View
                    style={[
                      pulseStyle,
                      {
                        position: "absolute",
                        width: 10,
                        height: 10,
                        borderRadius: 5,
                        backgroundColor: "#EF4444",
                      },
                    ]}
                  />
                ) : null}
                <View
                  style={{
                    width: 8,
                    height: 8,
                    borderRadius: 4,
                    backgroundColor: hasThreats ? "#EF4444" : "#10B981",
                  }}
                />
              </View>
            </View>
            <View
              className="h-9 w-9 items-center justify-center rounded-lg border"
              style={{
                backgroundColor: hasThreats
                  ? "rgba(239, 68, 68, 0.20)"
                  : "rgba(16, 185, 129, 0.20)",
                borderColor: hasThreats
                  ? "rgba(239, 68, 68, 0.50)"
                  : "rgba(16, 185, 129, 0.50)",
              }}
            >
              {hasThreats ? (
                <ShieldExclamationPoint size={18} color="#FCA5A5" />
              ) : (
                <ShieldCheck size={18} color="#6EE7B7" />
              )}
            </View>
          </View>
          <Text
            style={{
              color: hasThreats ? "#FCA5A5" : "#F8FAFC",
              fontVariant: ["tabular-nums"],
            }}
            className="mt-2.5 text-[28px] font-black leading-tight"
          >
            {formatCompactNumber(activeThreats)}
          </Text>
          <View className="mt-1.5 flex-row items-center justify-between">
            <Text
              className="text-[13px] font-bold"
              style={{ color: hasThreats ? "#FCA5A5" : "#6EE7B7" }}
            >
              {hasThreats ? "ALERTING" : "NOMINAL"}
            </Text>
            <Text className="text-xs font-bold uppercase tracking-wide text-[#CBD5E1]">
              {isCriticalFiltered ? "Filter Active" : "Tap Filter"}
            </Text>
          </View>
        </Pressable>

        {/* Card 3: Flagged IPs */}
        <Pressable
          onPress={() => {
            if (onInspectFlagged && flaggedIps > 0) {
              onInspectFlagged();
            } else {
              toggleCard("flagged");
            }
          }}
          accessibilityRole="button"
          accessibilityState={{ expanded: expandedCard === "flagged" }}
          accessibilityLabel={`Flagged source IPs: ${flaggedIps}. Tap to inspect top host or details.`}
          style={[
            cardWidthStyle,
            SURFACE_CARD_STYLE,
            expandedCard === "flagged"
              ? { borderColor: SOC_COLORS.borderActiveAmber }
              : null,
          ]}
          className="rounded-2xl border p-4"
        >
          <View className="flex-row items-center justify-between">
            <Text className="text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
              Flagged IPs
            </Text>
            <View className="h-9 w-9 items-center justify-center rounded-lg bg-[#F59E0B]/20 border border-[#F59E0B]/45">
              <Radar size={18} color="#FCD34D" />
            </View>
          </View>
          <Text
            style={{ fontVariant: ["tabular-nums"] }}
            className="mt-2.5 text-[28px] font-black leading-tight text-[#F8FAFC]"
          >
            {formatCompactNumber(flaggedIps)}
          </Text>
          <View className="mt-1.5 flex-row items-center justify-between">
            <Text className="text-[13px] font-medium text-[#CBD5E1]">
              {flaggedIps > 0 ? "Tap to inspect top" : "Distinct hosts"}
            </Text>
            <Text className="text-xs font-bold uppercase text-[#FCD34D]">
              {flaggedIps > 0 ? "Inspect" : "Info"}
            </Text>
          </View>
          {expandedCard === "flagged" ? (
            <View className="mt-3 border-t border-[#334155] pt-2.5">
              <Text className="text-xs leading-5 text-[#E2E8F0]">
                Tracks unique offending source IPs with 2.5s cooldown deduplication.
              </Text>
            </View>
          ) : null}
        </Pressable>

        {/* Card 4: Model Confidence */}
        <Pressable
          onPress={() => toggleCard("confidence")}
          accessibilityRole="button"
          accessibilityState={{ expanded: expandedCard === "confidence" }}
          accessibilityLabel={`Average ML model confidence: ${formatPercent(avgConfidence)}. Tap for ensemble details.`}
          style={[
            cardWidthStyle,
            SURFACE_CARD_STYLE,
            expandedCard === "confidence"
              ? { borderColor: SOC_COLORS.borderActiveEmerald }
              : null,
          ]}
          className="rounded-2xl border p-4"
        >
          <View className="flex-row items-center justify-between">
            <Text className="text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
              Model Confidence
            </Text>
            <View className="h-9 w-9 items-center justify-center rounded-lg bg-[#10B981]/20 border border-[#10B981]/45">
              <BrainCircuit size={18} color="#6EE7B7" />
            </View>
          </View>
          <Text
            style={{ fontVariant: ["tabular-nums"] }}
            className="mt-2.5 text-[28px] font-black leading-tight text-[#F8FAFC]"
          >
            {formatPercent(avgConfidence)}
          </Text>
          <View className="mt-1.5 flex-row items-center justify-between">
            <Text className="text-[13px] font-semibold text-[#6EE7B7]">
              RF + 1D-CNN avg
            </Text>
            {expandedCard === "confidence" ? (
              <ChevronUp size={15} color="#6EE7B7" />
            ) : (
              <ChevronDown size={15} color="#CBD5E1" />
            )}
          </View>
          {expandedCard === "confidence" ? (
            <View className="mt-3 border-t border-[#334155] pt-2.5">
              <Text className="font-mono text-xs text-[#E2E8F0]">
                Score = 0.4 × RF + 0.6 × 1D-CNN
              </Text>
              <Text className="mt-1 font-mono text-xs text-[#CBD5E1]">
                Zero-day gate: IsoForest sigmoid
              </Text>
            </View>
          ) : null}
        </Pressable>
      </View>

      {/* Interactive Severity Breakdown Pills */}
      <View
        style={SURFACE_CARD_STYLE}
        className="flex-row flex-wrap items-center gap-2.5 rounded-2xl border px-4 py-3.5"
      >
        <Text className="mr-1 text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
          Severity Breakdown
        </Text>
        {SEVERITY_ORDER.map((sev) => {
          const visual = SEVERITY_CONFIG[sev];
          const Icon = visual.icon;
          const count = severityCounts[sev] ?? 0;
          const isSelected = activeFilter === sev;

          return (
            <Pressable
              key={sev}
              onPress={() => onFilterSeverity?.(isSelected ? "ALL" : sev)}
              accessibilityRole="button"
              accessibilityState={{ selected: isSelected }}
              accessibilityLabel={`Filter by ${visual.label} severity (${count} alerts)`}
              className="min-h-[36px] flex-row items-center gap-2 rounded-full border px-3.5 py-1.5"
              style={{
                backgroundColor: isSelected ? visual.bg : SOC_COLORS.bgNested,
                borderColor: isSelected ? visual.accent : visual.border,
              }}
            >
              {isSelected ? (
                <Check size={14} color={visual.text} />
              ) : (
                <Icon size={14} color={visual.text} />
              )}
              <Text
                className="text-xs font-bold tracking-wide"
                style={{ color: visual.text }}
              >
                {visual.label}
              </Text>
              <Text
                style={{ fontVariant: ["tabular-nums"] }}
                className="text-xs font-bold text-[#F8FAFC]"
              >
                {count}
              </Text>
            </Pressable>
          );
        })}

        {activeFilter !== "ALL" && onFilterSeverity ? (
          <Pressable
            onPress={() => onFilterSeverity("ALL")}
            accessibilityRole="button"
            accessibilityLabel="Reset severity filter"
            className="ml-auto min-h-[36px] justify-center rounded-full border border-[#546885] bg-[#070B14] px-3 py-1"
          >
            <Text className="text-xs font-bold text-[#67E8F9]">
              Show All
            </Text>
          </Pressable>
        ) : null}
      </View>
    </View>
  );
}
