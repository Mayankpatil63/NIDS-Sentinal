import React, { useEffect, useRef } from "react";
import { Animated, Easing, Text, View, useWindowDimensions } from "react-native";
import {
  BrainCircuit,
  Network,
  Radar,
  ShieldCheck,
  ShieldExclamationPoint,
} from "lucide-react-native";
import { formatCompactNumber, formatPercent } from "@/lib/format";
import { SEVERITY_CONFIG, SEVERITY_ORDER } from "@/lib/severity";
import type { Severity, TrafficStat } from "@/types/nids";

interface SeverityCardsProps {
  stats: TrafficStat | null;
}

export function SeverityCards({ stats }: SeverityCardsProps) {
  const { width } = useWindowDimensions();
  const isWide = width >= 900;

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

  return (
    <View className="gap-3">
      {/* 4 KPI Cards */}
      <View className="flex-row flex-wrap justify-between gap-y-3">
        {/* Card 1: Total Packets */}
        <View
          style={[cardWidthStyle, { backgroundColor: "rgba(13, 20, 36, 0.84)" }]}
          className="rounded-2xl border border-[#1E293B] p-4"
          accessibilityLabel={`Total packets analyzed: ${totalPackets}`}
        >
          <View className="flex-row items-center justify-between">
            <Text className="text-xs font-semibold uppercase tracking-wider text-[#9CA3AF]">
              Total Packets
            </Text>
            <View className="h-8 w-8 items-center justify-center rounded-lg bg-[#06B6D4]/15">
              <Network size={17} color="#06B6D4" />
            </View>
          </View>
          <Text className="mt-2 text-2xl font-bold text-[#F9FAFB]">
            {formatCompactNumber(totalPackets)}
          </Text>
          <Text className="mt-1 text-xs text-[#9CA3AF]">
            {Math.round(stats?.packets_per_sec ?? 0)} pkt/s current
          </Text>
        </View>

        {/* Card 2: Active Threats */}
        <View
          style={[cardWidthStyle, { backgroundColor: "rgba(13, 20, 36, 0.84)" }]}
          className={`rounded-2xl border p-4 ${
            hasThreats
              ? "border-[#EF4444]/45"
              : "border-[#1E293B]"
          }`}
          accessibilityLabel={`Active threats detected: ${activeThreats}`}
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
          <Text
            className="mt-1 text-xs font-medium"
            style={{ color: hasThreats ? "#FCA5A5" : "#6EE7B7" }}
          >
            {hasThreats ? "ALERTING" : "NOMINAL"}
          </Text>
        </View>

        {/* Card 3: Flagged IPs */}
        <View
          style={[cardWidthStyle, { backgroundColor: "rgba(13, 20, 36, 0.84)" }]}
          className="rounded-2xl border border-[#1E293B] p-4"
          accessibilityLabel={`Flagged source IPs: ${flaggedIps}`}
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
          <Text className="mt-1 text-xs text-[#9CA3AF]">
            Distinct suspicious hosts
          </Text>
        </View>

        {/* Card 4: Model Confidence */}
        <View
          style={[cardWidthStyle, { backgroundColor: "rgba(13, 20, 36, 0.84)" }]}
          className="rounded-2xl border border-[#1E293B] p-4"
          accessibilityLabel={`Average ML model confidence: ${formatPercent(avgConfidence)}`}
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
          <Text className="mt-1 text-xs text-[#9CA3AF]">
            RF + 1D-CNN ensemble avg
          </Text>
        </View>
      </View>

      {/* Severity Breakdown Pills */}
      <View
        style={{ backgroundColor: "rgba(13, 20, 36, 0.84)" }}
        className="flex-row flex-wrap gap-2 rounded-2xl border border-[#1E293B] px-4 py-3"
      >
        <Text className="mr-1 self-center text-xs font-semibold uppercase tracking-wider text-[#9CA3AF]">
          Severity Breakdown
        </Text>
        {SEVERITY_ORDER.map((sev) => {
          const visual = SEVERITY_CONFIG[sev];
          const Icon = visual.icon;
          const count = severityCounts[sev] ?? 0;

          return (
            <View
              key={sev}
              className="flex-row items-center gap-1.5 rounded-full border px-2.5 py-1"
              style={{
                backgroundColor: visual.bg,
                borderColor: visual.border,
              }}
              accessibilityLabel={`${visual.label} alerts: ${count}`}
            >
              <Icon size={13} color={visual.text} />
              <Text
                className="text-xs font-bold"
                style={{ color: visual.text }}
              >
                {visual.label}
              </Text>
              <Text className="text-xs font-semibold text-[#F9FAFB]">
                {count}
              </Text>
            </View>
          );
        })}
      </View>
    </View>
  );
}
