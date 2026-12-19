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
  const totalSeverityAlerts = SEVERITY_ORDER.reduce(
    (sum, s) => sum + (severityCounts[s] ?? 0),
    0
  );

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

  const toggleCard = (id: string) => {
    setExpandedCard((prev) => (prev === id ? null : id));
  };

  const isCriticalFiltered = activeFilter === "CRITICAL";

  return (
    <View
      style={SURFACE_CARD_STYLE}
      className="soc-glass overflow-hidden rounded-2xl border"
    >
      {/* Unified 4-Cell Telemetry KPI Strip */}
      <View className={isWide ? "flex-row" : "flex-row flex-wrap"}>
        {/* Cell 1: Total Packets */}
        <Pressable
          onPress={() => toggleCard("packets")}
          accessibilityRole="button"
          accessibilityState={{ expanded: expandedCard === "packets" }}
          accessibilityLabel={`Total packets analyzed: ${totalPackets}. Tap to toggle rate breakdown.`}
          style={{
            width: isWide ? "25%" : "50%",
            borderTopWidth: 2,
            borderTopColor: "#22D3EE",
            borderRightWidth: 1,
            borderRightColor: SOC_COLORS.borderSubtle,
            borderBottomWidth: isWide ? 0 : 1,
            borderBottomColor: SOC_COLORS.borderSubtle,
            backgroundColor:
              expandedCard === "packets"
                ? "rgba(6, 182, 212, 0.10)"
                : "transparent",
          }}
          className="p-4"
        >
          <View className="flex-row items-center justify-between">
            <Text className="text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
              Traffic Checked
            </Text>
            <Network size={16} color="#67E8F9" />
          </View>
          <Text
            style={{ fontVariant: ["tabular-nums"] }}
            className="mt-2 text-[30px] font-black leading-tight text-[#F8FAFC]"
          >
            {formatCompactNumber(totalPackets)}
          </Text>
          <View className="mt-1.5 flex-row items-center justify-between">
            <Text className="text-xs font-semibold text-[#67E8F9]">
              {Math.round(stats?.packets_per_sec ?? 0)} pkt/s
            </Text>
            {expandedCard === "packets" ? (
              <ChevronUp size={14} color="#67E8F9" />
            ) : (
              <ChevronDown size={14} color="#CBD5E1" />
            )}
          </View>
          {expandedCard === "packets" ? (
            <View className="mt-2.5 border-t border-[#334155] pt-2">
              <Text className="font-mono text-xs text-[#E2E8F0]">
                {formatBytesPerSec(stats?.bytes_per_sec ?? 0)}
              </Text>
              <Text className="mt-0.5 font-mono text-xs text-[#CBD5E1]">
                Mode: {(stats?.capture_mode ?? "idle").toUpperCase()}
              </Text>
            </View>
          ) : null}
        </Pressable>

        {/* Cell 2: Active Threats */}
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
          style={{
            width: isWide ? "25%" : "50%",
            borderTopWidth: 2,
            borderTopColor: hasThreats ? "#EF4444" : "#10B981",
            borderRightWidth: isWide ? 1 : 0,
            borderRightColor: SOC_COLORS.borderSubtle,
            borderBottomWidth: isWide ? 0 : 1,
            borderBottomColor: SOC_COLORS.borderSubtle,
            backgroundColor: isCriticalFiltered
              ? "rgba(239, 68, 68, 0.14)"
              : "transparent",
          }}
          className="p-4"
        >
          <View className="flex-row items-center justify-between">
            <View className="flex-row items-center gap-2">
              <Text className="text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
                Threats Found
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
            {hasThreats ? (
              <ShieldExclamationPoint size={16} color="#FCA5A5" />
            ) : (
              <ShieldCheck size={16} color="#6EE7B7" />
            )}
          </View>
          <Text
            style={{
              color: hasThreats ? "#FCA5A5" : "#F8FAFC",
              fontVariant: ["tabular-nums"],
            }}
            className="mt-2 text-[30px] font-black leading-tight"
          >
            {formatCompactNumber(activeThreats)}
          </Text>
          <View className="mt-1.5 flex-row items-center justify-between">
            <Text
              className="text-xs font-bold"
              style={{ color: hasThreats ? "#FCA5A5" : "#6EE7B7" }}
            >
              {hasThreats ? "ALERTS ACTIVE" : "ALL CLEAR"}
            </Text>
            <Text className="text-xs font-bold uppercase text-[#CBD5E1]">
              {isCriticalFiltered ? "Filtered" : "Tap to Filter"}
            </Text>
          </View>
        </Pressable>

        {/* Cell 3: Flagged IPs */}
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
          style={{
            width: isWide ? "25%" : "50%",
            borderTopWidth: 2,
            borderTopColor: "#F59E0B",
            borderRightWidth: 1,
            borderRightColor: SOC_COLORS.borderSubtle,
            backgroundColor:
              expandedCard === "flagged"
                ? "rgba(245, 158, 11, 0.10)"
                : "transparent",
          }}
          className="p-4"
        >
          <View className="flex-row items-center justify-between">
            <Text className="text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
              Suspicious Devices
            </Text>
            <Radar size={16} color="#FCD34D" />
          </View>
          <Text
            style={{ fontVariant: ["tabular-nums"] }}
            className="mt-2 text-[30px] font-black leading-tight text-[#F8FAFC]"
          >
            {formatCompactNumber(flaggedIps)}
          </Text>
          <View className="mt-1.5 flex-row items-center justify-between">
            <Text className="text-xs font-medium text-[#CBD5E1]">
              Unique IP addresses
            </Text>
            <Text className="text-xs font-bold uppercase text-[#FCD34D]">
              {flaggedIps > 0 ? "Inspect" : "Info"}
            </Text>
          </View>
          {expandedCard === "flagged" ? (
            <View className="mt-2.5 border-t border-[#334155] pt-2">
              <Text className="text-xs leading-4 text-[#E2E8F0]">
                Number of distinct IP addresses that triggered a security alert.
              </Text>
            </View>
          ) : null}
        </Pressable>

        {/* Cell 4: Model Confidence */}
        <Pressable
          onPress={() => toggleCard("confidence")}
          accessibilityRole="button"
          accessibilityState={{ expanded: expandedCard === "confidence" }}
          accessibilityLabel={`Average ML model confidence: ${formatPercent(avgConfidence)}. Tap for ensemble details.`}
          style={{
            width: isWide ? "25%" : "50%",
            borderTopWidth: 2,
            borderTopColor: "#10B981",
            backgroundColor:
              expandedCard === "confidence"
                ? "rgba(16, 185, 129, 0.10)"
                : "transparent",
          }}
          className="p-4"
        >
          <View className="flex-row items-center justify-between">
            <Text className="text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
              AI Confidence
            </Text>
            <BrainCircuit size={16} color="#6EE7B7" />
          </View>
          <Text
            style={{ fontVariant: ["tabular-nums"] }}
            className="mt-2 text-[30px] font-black leading-tight text-[#F8FAFC]"
          >
            {formatPercent(avgConfidence)}
          </Text>
          <View className="mt-1.5 flex-row items-center justify-between">
            <Text className="text-xs font-semibold text-[#6EE7B7]">
              Average certainty
            </Text>
            {expandedCard === "confidence" ? (
              <ChevronUp size={14} color="#6EE7B7" />
            ) : (
              <ChevronDown size={14} color="#CBD5E1" />
            )}
          </View>
          {expandedCard === "confidence" ? (
            <View className="mt-2.5 border-t border-[#334155] pt-2">
              <Text className="font-mono text-xs text-[#E2E8F0]">
                How sure the AI is on average when flagging threats.
              </Text>
              <Text className="mt-0.5 font-mono text-xs text-[#CBD5E1]">
                Combines Random Forest, 1D-CNN &amp; Isolation Forest
              </Text>
            </View>
          ) : null}
        </Pressable>
      </View>

      {/* Proportional Severity Spectrum Bar + Interactive Filter Strip */}
      <View className="border-t border-[#1E293B] bg-[#060912]/90 px-4 py-3">
        {totalSeverityAlerts > 0 ? (
          <View className="mb-2.5 flex-row h-1.5 w-full overflow-hidden rounded-full bg-[#1E293B]">
            {SEVERITY_ORDER.map((sev) => {
              const cnt = severityCounts[sev] ?? 0;
              if (cnt <= 0) return null;
              return (
                <View
                  key={sev}
                  style={{
                    flex: cnt,
                    backgroundColor: SEVERITY_CONFIG[sev].accent,
                  }}
                />
              );
            })}
          </View>
        ) : null}

        <View className="flex-row flex-wrap items-center gap-2">
          <Text className="mr-1 text-xs font-bold uppercase tracking-wider text-[#94A3B8]">
            Risk Level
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
                className="min-h-[34px] flex-row items-center gap-1.5 rounded-lg border px-3 py-1"
                style={{
                  backgroundColor: isSelected ? visual.bg : "rgba(13, 19, 34, 0.72)",
                  borderColor: isSelected ? visual.accent : SOC_COLORS.borderSubtle,
                }}
              >
                {isSelected ? (
                  <Check size={13} color={visual.text} />
                ) : (
                  <Icon size={13} color={visual.text} />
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
              className="ml-auto min-h-[34px] justify-center rounded-lg border border-[#38BDF8]/50 bg-[#082032] px-3 py-1"
            >
              <Text className="text-xs font-bold text-[#67E8F9]">
                Clear Filter
              </Text>
            </Pressable>
          ) : null}
        </View>
      </View>
    </View>
  );
}
