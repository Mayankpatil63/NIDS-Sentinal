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

  const cardWidthStyle = { width: (isWide ? "24.2%" : "48.8%") as `${number}%` };
  const cardGlassBase = {
    backgroundColor: "rgba(8, 12, 22, 0.88)",
    borderTopColor: "rgba(255, 255, 255, 0.08)",
  };

  const toggleCard = (id: string) => {
    setExpandedCard((prev) => (prev === id ? null : id));
  };

  const isCriticalFiltered = activeFilter === "CRITICAL";

  return (
    <View className="gap-3">
      {/* 4 Interactive KPI Cards */}
      <View className="flex-row flex-wrap justify-between gap-y-3">
        {/* Card 1: Total Packets */}
        <Pressable
          onPress={() => toggleCard("packets")}
          accessibilityRole="button"
          accessibilityState={{ expanded: expandedCard === "packets" }}
          accessibilityLabel={`Total packets analyzed: ${totalPackets}. Tap to toggle rate breakdown.`}
          style={[
            cardWidthStyle,
            cardGlassBase,
            expandedCard === "packets"
              ? { borderColor: "rgba(6, 182, 212, 0.6)" }
              : null,
          ]}
          className="rounded-2xl border border-[#1E293B] p-4"
        >
          <View className="flex-row items-center justify-between">
            <Text className="text-xs font-semibold uppercase tracking-wider text-[#9CA3AF]">
              Total Packets
            </Text>
            <View className="h-8 w-8 items-center justify-center rounded-lg bg-[#06B6D4]/15">
              <Network size={17} color="#22D3EE" />
            </View>
          </View>
          <Text className="mt-2 text-2xl font-bold text-[#F9FAFB]">
            {formatCompactNumber(totalPackets)}
          </Text>
          <View className="mt-1 flex-row items-center justify-between">
            <Text className="text-xs text-[#67E8F9]">
              {Math.round(stats?.packets_per_sec ?? 0)} pkt/s current
            </Text>
            {expandedCard === "packets" ? (
              <ChevronUp size={13} color="#67E8F9" />
            ) : (
              <ChevronDown size={13} color="#64748B" />
            )}
          </View>
          {expandedCard === "packets" ? (
            <View className="mt-2.5 border-t border-[#1E293B] pt-2">
              <Text className="font-mono text-[11px] text-[#CBD5E1]">
                Bandwidth: {formatBytesPerSec(stats?.bytes_per_sec ?? 0)}
              </Text>
              <Text className="mt-0.5 font-mono text-[11px] text-[#94A3B8]">
                Mode: {(stats?.capture_mode ?? "idle").toUpperCase()} · 10s flow window
              </Text>
            </View>
          ) : null}
        </Pressable>

        {/* Card 2: Active Threats (Tap filters Critical alerts) */}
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
            cardGlassBase,
            isCriticalFiltered
              ? { borderColor: "rgba(239, 68, 68, 0.78)" }
              : null,
          ]}
          className={`rounded-2xl border p-4 ${
            hasThreats ? "border-[#EF4444]/45" : "border-[#1E293B]"
          }`}
        >
          <View className="flex-row items-center justify-between">
            <View className="flex-row items-center gap-1.5">
              <Text className="text-xs font-semibold uppercase tracking-wider text-[#9CA3AF]">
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
                    width: 7,
                    height: 7,
                    borderRadius: 4,
                    backgroundColor: hasThreats ? "#EF4444" : "#10B981",
                  }}
                />
              </View>
            </View>
            <View
              className="h-8 w-8 items-center justify-center rounded-lg"
              style={{
                backgroundColor: hasThreats
                  ? "rgba(239, 68, 68, 0.16)"
                  : "rgba(16, 185, 129, 0.16)",
              }}
            >
              {hasThreats ? (
                <ShieldExclamationPoint size={17} color="#EF4444" />
              ) : (
                <ShieldCheck size={17} color="#10B981" />
              )}
            </View>
          </View>
          <Text
            className="mt-2 text-2xl font-bold"
            style={{ color: hasThreats ? "#FCA5A5" : "#F9FAFB" }}
          >
            {formatCompactNumber(activeThreats)}
          </Text>
          <View className="mt-1 flex-row items-center justify-between">
            <Text
              className="text-xs font-medium"
              style={{ color: hasThreats ? "#FCA5A5" : "#6EE7B7" }}
            >
              {hasThreats ? "ALERTING" : "NOMINAL"}
            </Text>
            <Text className="text-[10px] font-bold uppercase tracking-wider text-[#94A3B8]">
              {isCriticalFiltered ? "FILTER ON" : "TAP FILTER"}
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
            cardGlassBase,
            expandedCard === "flagged"
              ? { borderColor: "rgba(245, 158, 11, 0.6)" }
              : null,
          ]}
          className="rounded-2xl border border-[#1E293B] p-4"
        >
          <View className="flex-row items-center justify-between">
            <Text className="text-xs font-semibold uppercase tracking-wider text-[#9CA3AF]">
              Flagged IPs
            </Text>
            <View className="h-8 w-8 items-center justify-center rounded-lg bg-[#F59E0B]/15">
              <Radar size={17} color="#F59E0B" />
            </View>
          </View>
          <Text className="mt-2 text-2xl font-bold text-[#F9FAFB]">
            {formatCompactNumber(flaggedIps)}
          </Text>
          <View className="mt-1 flex-row items-center justify-between">
            <Text className="text-xs text-[#9CA3AF]">
              {flaggedIps > 0 ? "Tap to inspect top" : "Distinct hosts"}
            </Text>
            <Text className="text-[10px] font-bold uppercase text-[#FCD34D]">
              {flaggedIps > 0 ? "INSPECT" : "INFO"}
            </Text>
          </View>
          {expandedCard === "flagged" ? (
            <View className="mt-2.5 border-t border-[#1E293B] pt-2">
              <Text className="text-[11px] text-[#CBD5E1]">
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
            cardGlassBase,
            expandedCard === "confidence"
              ? { borderColor: "rgba(16, 185, 129, 0.6)" }
              : null,
          ]}
          className="rounded-2xl border border-[#1E293B] p-4"
        >
          <View className="flex-row items-center justify-between">
            <Text className="text-xs font-semibold uppercase tracking-wider text-[#9CA3AF]">
              Model Confidence
            </Text>
            <View className="h-8 w-8 items-center justify-center rounded-lg bg-[#10B981]/15">
              <BrainCircuit size={17} color="#10B981" />
            </View>
          </View>
          <Text className="mt-2 text-2xl font-bold text-[#F9FAFB]">
            {formatPercent(avgConfidence)}
          </Text>
          <View className="mt-1 flex-row items-center justify-between">
            <Text className="text-xs text-[#6EE7B7]">
              RF + 1D-CNN avg
            </Text>
            {expandedCard === "confidence" ? (
              <ChevronUp size={13} color="#6EE7B7" />
            ) : (
              <ChevronDown size={13} color="#64748B" />
            )}
          </View>
          {expandedCard === "confidence" ? (
            <View className="mt-2.5 border-t border-[#1E293B] pt-2">
              <Text className="font-mono text-[11px] text-[#CBD5E1]">
                Score = 0.4 × RF + 0.6 × 1D-CNN
              </Text>
              <Text className="mt-0.5 font-mono text-[11px] text-[#94A3B8]">
                Zero-day gate: IsoForest sigmoid
              </Text>
            </View>
          ) : null}
        </Pressable>
      </View>

      {/* Interactive Severity Breakdown Pills */}
      <View
        style={cardGlassBase}
        className="flex-row flex-wrap items-center gap-2 rounded-2xl border border-[#1E293B] px-4 py-3"
      >
        <Text className="mr-1 text-xs font-semibold uppercase tracking-wider text-[#9CA3AF]">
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
              onPress={() =>
                onFilterSeverity?.(isSelected ? "ALL" : sev)
              }
              accessibilityRole="button"
              accessibilityState={{ selected: isSelected }}
              accessibilityLabel={`Filter by ${visual.label} severity (${count} alerts)`}
              className="flex-row items-center gap-1.5 rounded-full border px-3 py-1"
              style={{
                backgroundColor: isSelected ? visual.bg : "rgba(15, 23, 42, 0.55)",
                borderColor: isSelected ? visual.accent : visual.border,
              }}
            >
              {isSelected ? (
                <Check size={12} color={visual.text} />
              ) : (
                <Icon size={13} color={visual.text} />
              )}
              <Text
                className="text-xs font-bold"
                style={{ color: visual.text }}
              >
                {visual.label}
              </Text>
              <Text className="text-xs font-semibold text-[#F9FAFB]">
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
            className="ml-auto rounded-full border border-[#334155] bg-[#0B1221] px-2.5 py-1"
          >
            <Text className="text-[11px] font-semibold text-[#67E8F9]">
              Show All
            </Text>
          </Pressable>
        ) : null}
      </View>
    </View>
  );
}
