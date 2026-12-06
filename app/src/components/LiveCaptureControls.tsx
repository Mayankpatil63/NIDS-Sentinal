import React from "react";
import { Pressable, Text, View } from "react-native";
import { PauseCircle, Radio, Trash2 } from "lucide-react-native";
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

  return (
    <View
      style={{ backgroundColor: "rgba(13, 20, 36, 0.84)" }}
      className="rounded-2xl border border-[#1E293B] p-4"
    >
      <View className="flex-row flex-wrap items-center justify-between gap-3">
        <View className="flex-row flex-wrap items-center gap-2.5">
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
        </View>

        <View className="flex-row flex-wrap items-center gap-2">
          <View
            className="flex-row rounded-lg border border-[#1F2937] bg-[#090D16] p-1"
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
    </View>
  );
}
