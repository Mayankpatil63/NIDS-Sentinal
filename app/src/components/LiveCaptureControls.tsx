import React, { useState } from "react";
import { Pressable, Text, View } from "react-native";
import { ChevronDown, ChevronUp, Cpu, PauseCircle, Radio, Trash2 } from "lucide-react-native";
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
      style={{
        backgroundColor: "rgba(8, 12, 22, 0.88)",
        borderTopColor: "rgba(255, 255, 255, 0.08)",
      }}
      className="rounded-2xl border border-[#1E293B] p-4"
    >
      <View className="flex-row flex-wrap items-center justify-between gap-3">
        <Pressable
          onPress={() => setShowSpecs((prev) => !prev)}
          accessibilityRole="button"
          accessibilityState={{ expanded: showSpecs }}
          accessibilityLabel="Toggle packet capture engine technical specs"
          className="flex-row flex-wrap items-center gap-2.5 rounded-xl py-0.5 pr-2"
        >
          <Text className="text-sm font-bold text-[#F9FAFB]">
            Packet Capture Engine
          </Text>
          <View
            className="flex-row items-center gap-1.5 rounded-full border px-2.5 py-1"
            style={{
              backgroundColor: isLive
                ? "rgba(16, 185, 129, 0.16)"
                : "rgba(107, 114, 128, 0.18)",
              borderColor: isLive
                ? "rgba(16, 185, 129, 0.50)"
                : "rgba(156, 163, 175, 0.45)",
            }}
          >
            <View
              className="h-2 w-2 rounded-full"
              style={{ backgroundColor: isLive ? "#10B981" : "#9CA3AF" }}
            />
            <Text
              className="text-xs font-bold uppercase tracking-wider"
              style={{ color: isLive ? "#6EE7B7" : "#D1D5DB" }}
            >
              {isLive ? "LIVE SNIFFER ACTIVE" : "CAPTURE PAUSED"}
            </Text>
          </View>
          <View className="flex-row items-center gap-1 rounded-full border border-[#1E293B] bg-[#04070E] px-2 py-0.5">
            <Cpu size={11} color="#67E8F9" />
            <Text className="text-[10px] font-semibold text-[#94A3B8]">
              Specs
            </Text>
            {showSpecs ? (
              <ChevronUp size={11} color="#67E8F9" />
            ) : (
              <ChevronDown size={11} color="#64748B" />
            )}
          </View>
        </Pressable>

        <View className="flex-row flex-wrap items-center gap-2">
          <View
            className="flex-row rounded-lg border border-[#1E293B] bg-[#03050A] p-1"
            accessibilityRole="radiogroup"
            accessibilityLabel="Live packet capture state"
          >
            <Pressable
              onPress={() => onChangeMode("live")}
              disabled={isPending}
              accessibilityRole="radio"
              accessibilityState={{ selected: isLive, disabled: isPending }}
              accessibilityLabel="Enable live Scapy network packet capture"
              className={`min-h-[36px] flex-row items-center gap-1.5 rounded-md px-3 py-1.5 ${
                isLive ? "bg-[#10B981]/20" : ""
              }`}
            >
              <Radio size={14} color={isLive ? "#6EE7B7" : "#9CA3AF"} />
              <Text
                className={`text-xs font-semibold ${
                  isLive ? "text-[#6EE7B7]" : "text-[#9CA3AF]"
                }`}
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
              className={`min-h-[36px] flex-row items-center gap-1.5 rounded-md px-3 py-1.5 ${
                !isLive ? "bg-[#374151]/45" : ""
              }`}
            >
              <PauseCircle size={14} color={!isLive ? "#F9FAFB" : "#9CA3AF"} />
              <Text
                className={`text-xs font-semibold ${
                  !isLive ? "text-[#F9FAFB]" : "text-[#9CA3AF]"
                }`}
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
              className="min-h-[38px] flex-row items-center gap-1.5 rounded-lg border border-[#EF4444]/40 bg-[#EF4444]/10 px-3 py-1.5"
              style={{ opacity: isPending ? 0.65 : 1 }}
            >
              <Trash2 size={13} color="#FCA5A5" />
              <Text className="text-xs font-semibold text-[#FCA5A5]">
                Clear Alerts
              </Text>
            </Pressable>
          ) : null}
        </View>
      </View>

      <Text className="mt-2.5 text-xs text-[#9CA3AF]">
        Inspects live IPv4 TCP/UDP/ICMP traffic through Scapy AsyncSniffer, a
        10s sliding-window NSL-KDD flow extractor, stateful signature rules, and
        the trained RF + Isolation Forest + 1D-CNN ensemble.
      </Text>

      {showSpecs ? (
        <View className="mt-3 flex-row flex-wrap gap-2 border-t border-[#1E293B] pt-3">
          {[
            { label: "Filter", value: "BPF ip (TCP/UDP/ICMP)" },
            { label: "Queue Cap", value: "2,000 packet events" },
            { label: "Flow Window", value: "10.0s sliding deque" },
            { label: "Alert Buffer", value: `${alertCount} / 150 in UI` },
          ].map((item) => (
            <View
              key={item.label}
              className="min-w-[140px] flex-1 rounded-xl border border-[#1E293B] bg-[#04070E] px-3 py-2"
            >
              <Text className="text-[10px] font-bold uppercase tracking-wider text-[#64748B]">
                {item.label}
              </Text>
              <Text className="mt-0.5 font-mono text-xs font-semibold text-[#67E8F9]">
                {item.value}
              </Text>
            </View>
          ))}
        </View>
      ) : null}
    </View>
  );
}
