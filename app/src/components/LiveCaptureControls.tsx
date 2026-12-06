import React, { useState } from "react";
import { Pressable, Text, View } from "react-native";
import { ChevronDown, ChevronUp, Cpu, PauseCircle, Radio, Trash2 } from "lucide-react-native";
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import type { CaptureMode } from "@/types/nids";

interface LiveCaptureControlsProps {
  captureMode: CaptureMode;
  isPending: boolean;
  alertCount: number;
  onChangeMode: (mode: CaptureMode) => void;
  onClearAlerts: () => void;
}

export function LiveCaptureControls({
  captureMode,
  isPending,
  alertCount,
  onChangeMode,
  onClearAlerts,
}: LiveCaptureControlsProps) {
  const isLive = captureMode === "live";
  const [showSpecs, setShowSpecs] = useState(false);

  return (
    <View
      style={SURFACE_CARD_STYLE}
      className="soc-glass h-full justify-between rounded-2xl border p-4"
    >
      <View className="flex-row flex-wrap items-center justify-between gap-3">
        <Pressable
          onPress={() => setShowSpecs((prev) => !prev)}
          accessibilityRole="button"
          accessibilityState={{ expanded: showSpecs }}
          accessibilityLabel="Toggle packet capture engine technical specs"
          className="flex-row flex-wrap items-center gap-2.5 rounded-xl border border-transparent py-1 pr-2"
        >
          <Text className="text-[15px] font-bold text-[#F8FAFC]">
            Packet Capture Engine
          </Text>
          <View
            className="flex-row items-center gap-1.5 rounded-full border px-3 py-1"
            style={{
              backgroundColor: isLive
                ? "rgba(16, 185, 129, 0.20)"
                : "rgba(100, 116, 139, 0.22)",
              borderColor: isLive
                ? "rgba(16, 185, 129, 0.65)"
                : "#546885",
            }}
          >
            <View
              className="h-2.5 w-2.5 rounded-full"
              style={{ backgroundColor: isLive ? "#10B981" : "#CBD5E1" }}
            />
            <Text
              className="text-xs font-bold uppercase tracking-wider"
              style={{ color: isLive ? "#6EE7B7" : "#E2E8F0" }}
            >
              {isLive ? "Live Sniffer Active" : "Capture Paused"}
            </Text>
          </View>
          <View
            style={SURFACE_NESTED_STYLE}
            className="flex-row items-center gap-1.5 rounded-full border px-2.5 py-1"
          >
            <Cpu size={13} color="#67E8F9" />
            <Text className="text-xs font-bold text-[#E2E8F0]">
              Specs
            </Text>
            {showSpecs ? (
              <ChevronUp size={13} color="#67E8F9" />
            ) : (
              <ChevronDown size={13} color="#CBD5E1" />
            )}
          </View>
        </Pressable>

        <View className="flex-row flex-wrap items-center gap-2.5">
          <View
            style={SURFACE_NESTED_STYLE}
            className="flex-row rounded-xl border p-1"
            accessibilityRole="radiogroup"
            accessibilityLabel="Live packet capture state"
          >
            <Pressable
              onPress={() => onChangeMode("live")}
              disabled={isPending}
              accessibilityRole="radio"
              accessibilityState={{ selected: isLive, disabled: isPending }}
              accessibilityLabel="Enable live Scapy network packet capture"
              className="min-h-[38px] flex-row items-center gap-1.5 rounded-lg px-3.5 py-1.5"
              style={{
                backgroundColor: isLive
                  ? "rgba(16, 185, 129, 0.24)"
                  : "transparent",
                borderWidth: 1,
                borderColor: isLive ? "rgba(16, 185, 129, 0.65)" : "transparent",
              }}
            >
              <Radio size={15} color={isLive ? "#6EE7B7" : "#CBD5E1"} />
              <Text
                className="text-[13px] font-bold"
                style={{ color: isLive ? "#6EE7B7" : "#CBD5E1" }}
              >
                Live Capture
              </Text>
            </Pressable>

            <Pressable
              onPress={() => onChangeMode("idle")}
              disabled={isPending}
              accessibilityRole="radio"
              accessibilityState={{ selected: !isLive, disabled: isPending }}
              accessibilityLabel="Pause live packet capture"
              className="min-h-[38px] flex-row items-center gap-1.5 rounded-lg px-3.5 py-1.5"
              style={{
                backgroundColor: !isLive
                  ? "rgba(51, 65, 85, 0.65)"
                  : "transparent",
                borderWidth: 1,
                borderColor: !isLive ? SOC_COLORS.borderStrong : "transparent",
              }}
            >
              <PauseCircle size={15} color={!isLive ? "#F8FAFC" : "#CBD5E1"} />
              <Text
                className="text-[13px] font-bold"
                style={{ color: !isLive ? "#F8FAFC" : "#CBD5E1" }}
              >
                Pause
              </Text>
            </Pressable>
          </View>

          {alertCount > 0 ? (
            <Pressable
              onPress={onClearAlerts}
              disabled={isPending}
              accessibilityRole="button"
              accessibilityLabel="Clear stored intrusion alerts"
              className="min-h-[40px] flex-row items-center gap-1.5 rounded-xl border border-[#EF4444]/60 bg-[#EF4444]/15 px-3.5 py-2"
              style={{ opacity: isPending ? 0.65 : 1 }}
            >
              <Trash2 size={14} color="#FCA5A5" />
              <Text className="text-[13px] font-bold text-[#FCA5A5]">
                Clear Alerts
              </Text>
            </Pressable>
          ) : null}
        </View>
      </View>

      <Text className="mt-3 text-[13px] leading-5 text-[#CBD5E1]">
        Inspects live IPv4 TCP, UDP, and ICMP traffic through Scapy AsyncSniffer, a
        10s sliding-window NSL-KDD flow extractor, stateful signature rules, and
        the trained RF, Isolation Forest, and 1D-CNN ensemble.
      </Text>

      {showSpecs ? (
        <View className="mt-3.5 flex-row flex-wrap gap-2.5 border-t border-[#334155] pt-3.5">
          {[
            { label: "Filter", value: "BPF ip (TCP/UDP/ICMP)" },
            { label: "Queue Cap", value: "2,000 packet events" },
            { label: "Flow Window", value: "10.0s sliding deque" },
            { label: "Alert Buffer", value: `${alertCount} / 150 in UI` },
          ].map((item) => (
            <View
              key={item.label}
              style={SURFACE_NESTED_STYLE}
              className="min-w-[150px] flex-1 rounded-xl border px-3.5 py-2.5"
            >
              <Text className="text-xs font-bold uppercase tracking-wider text-[#94A3B8]">
                {item.label}
              </Text>
              <Text className="mt-1 font-mono text-[13px] font-bold text-[#67E8F9]">
                {item.value}
              </Text>
            </View>
          ))}
        </View>
      ) : null}
    </View>
  );
}
