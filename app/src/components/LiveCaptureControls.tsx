import React, { useState } from "react";
import { Platform, Pressable, Text, View } from "react-native";
import { ChevronDown, ChevronUp, Cpu, FileUp, Lock, PauseCircle, Play, Radio, Square, Trash2 } from "lucide-react-native";
import { uploadPcapReplay } from "@/lib/api";
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import type { CaptureMode, SimulationScenario } from "@/types/nids";

const SIM_SCENARIOS: { id: SimulationScenario; label: string; accent: string }[] = [
  { id: "normal", label: "Normal", accent: "#22D3EE" },
  { id: "syn_flood", label: "SYN Flood", accent: "#EF4444" },
  { id: "port_scan", label: "Port Scan", accent: "#F59E0B" },
  { id: "icmp_sweep", label: "ICMP Sweep", accent: "#38BDF8" },
  { id: "sqli", label: "SQLi", accent: "#FB7185" },
  { id: "brute_force", label: "Brute Force", accent: "#F97316" },
  { id: "mixed", label: "Mixed", accent: "#A78BFA" },
  { id: "stop", label: "Stop", accent: "#94A3B8" },
];

interface LiveCaptureControlsProps {
  captureMode: CaptureMode;
  activeScenario?: SimulationScenario;
  liveCaptureActive?: boolean;
  fallbackReason?: string | null;
  isPending: boolean;
  alertCount: number;
  isReadOnly?: boolean;
  allowLiveCapture?: boolean;
  onRequireAuth?: () => void;
  onChangeMode: (mode: CaptureMode) => void;
  onSimulate?: (scenario: SimulationScenario) => void;
  onPcapReplayed?: () => void;
  onClearAlerts: () => void;
}

export function LiveCaptureControls({
  captureMode,
  activeScenario = "stop",
  liveCaptureActive = false,
  fallbackReason = null,
  isPending,
  alertCount,
  isReadOnly = false,
  allowLiveCapture = true,
  onRequireAuth,
  onChangeMode,
  onSimulate,
  onPcapReplayed,
  onClearAlerts,
}: LiveCaptureControlsProps) {
  const isLive = captureMode === "live" && liveCaptureActive;
  const hasDriverWarning = Boolean(fallbackReason) && !isLive;
  const [showSpecs, setShowSpecs] = useState(false);
  const [pcapPending, setPcapPending] = useState(false);
  const [pcapMessage, setPcapMessage] = useState<string | null>(null);
  const liveDisabled = isPending || isReadOnly || !allowLiveCapture;
  const controlDisabled = isPending || isReadOnly;

  const handlePickPcap = () => {
    if (isReadOnly) {
      onRequireAuth?.();
      return;
    }
    if (Platform.OS !== "web" || typeof document === "undefined") return;
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".pcap,.pcapng";
    input.onchange = async () => {
      const file = input.files?.[0];
      if (!file) return;
      setPcapPending(true);
      setPcapMessage(null);
      try {
        const res = await uploadPcapReplay(file);
        setPcapMessage(
          `Replayed ${res.filename}: ${res.packets_parsed} packets, ${res.alerts_generated} alert(s).`
        );
        onPcapReplayed?.();
      } catch (err) {
        setPcapMessage(
          err instanceof Error ? err.message : "PCAP replay failed."
        );
      } finally {
        setPcapPending(false);
      }
    };
    input.click();
  };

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
                : hasDriverWarning
                  ? "rgba(245, 158, 11, 0.18)"
                  : "rgba(100, 116, 139, 0.22)",
              borderColor: isLive
                ? "rgba(16, 185, 129, 0.65)"
                : hasDriverWarning
                  ? "rgba(245, 158, 11, 0.65)"
                  : "#546885",
            }}
          >
            <View
              className="h-2.5 w-2.5 rounded-full"
              style={{
                backgroundColor: isLive
                  ? "#10B981"
                  : hasDriverWarning
                    ? "#F59E0B"
                    : "#CBD5E1",
              }}
            />
            <Text
              className="text-xs font-bold uppercase tracking-wider"
              style={{
                color: isLive
                  ? "#6EE7B7"
                  : hasDriverWarning
                    ? "#FCD34D"
                    : "#E2E8F0",
              }}
            >
              {isLive
                ? "Live NIC Active"
                : hasDriverWarning
                  ? "No Pcap Driver"
                  : "Capture Paused"}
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
              disabled={liveDisabled}
              accessibilityRole="radio"
              accessibilityState={{ selected: isLive, disabled: liveDisabled }}
              accessibilityLabel="Enable live Scapy network packet capture"
              className="min-h-[38px] flex-row items-center gap-1.5 rounded-lg px-3.5 py-1.5"
              style={{
                opacity: liveDisabled ? 0.5 : 1,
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
                {allowLiveCapture ? "Live Capture" : "Live Disabled"}
              </Text>
            </Pressable>

            <Pressable
              onPress={() => onChangeMode("idle")}
              disabled={controlDisabled}
              accessibilityRole="radio"
              accessibilityState={{ selected: !isLive, disabled: controlDisabled }}
              accessibilityLabel="Pause live packet capture"
              className="min-h-[38px] flex-row items-center gap-1.5 rounded-lg px-3.5 py-1.5"
              style={{
                opacity: controlDisabled ? 0.5 : 1,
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

          {isReadOnly && onRequireAuth ? (
            <Pressable
              onPress={onRequireAuth}
              accessibilityRole="button"
              accessibilityLabel="Sign in as admin to modify capture settings"
              className="min-h-[40px] flex-row items-center gap-1.5 rounded-xl border border-[#F59E0B]/60 bg-[#F59E0B]/15 px-3.5 py-2"
            >
              <Lock size={14} color="#FCD34D" />
              <Text className="text-[13px] font-bold text-[#FCD34D]">
                Admin Unlock
              </Text>
            </Pressable>
          ) : null}

          {Platform.OS === "web" && !isReadOnly ? (
            <Pressable
              onPress={handlePickPcap}
              disabled={pcapPending || isPending}
              accessibilityRole="button"
              accessibilityLabel="Upload and replay PCAP file"
              style={{
                ...SURFACE_NESTED_STYLE,
                opacity: pcapPending || isPending ? 0.6 : 1,
              }}
              className="min-h-[40px] flex-row items-center gap-1.5 rounded-xl border px-3.5 py-2"
            >
              <FileUp size={14} color="#67E8F9" />
              <Text className="text-[13px] font-bold text-[#67E8F9]">
                {pcapPending ? "Replaying..." : "Replay PCAP"}
              </Text>
            </Pressable>
          ) : null}

          {alertCount > 0 && !isReadOnly ? (
            <Pressable
              onPress={onClearAlerts}
              disabled={controlDisabled}
              accessibilityRole="button"
              accessibilityLabel="Clear stored intrusion alerts"
              className="min-h-[40px] flex-row items-center gap-1.5 rounded-xl border border-[#EF4444]/60 bg-[#EF4444]/15 px-3.5 py-2"
              style={{ opacity: controlDisabled ? 0.65 : 1 }}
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

      {hasDriverWarning ? (
        <View className="mt-2.5 rounded-xl border border-[#F59E0B]/45 bg-[#F59E0B]/10 px-3 py-2">
          <Text className="text-xs font-medium text-[#FCD34D]">
            {fallbackReason} Simulator and Replay PCAP remain ready.
          </Text>
        </View>
      ) : null}

      {pcapMessage ? (
        <Text className="mt-2 font-mono text-xs font-semibold text-[#6EE7B7]">
          {pcapMessage}
        </Text>
      ) : null}

      {onSimulate ? (
        <View className="mt-3 border-t border-[#1E293B] pt-3">
          <View className="mb-2 flex-row items-center justify-between gap-2">
            <Text className="text-[11px] font-bold uppercase tracking-wider text-[#94A3B8]">
              Attack &amp; Traffic Simulator
            </Text>
            <Text className="font-mono text-[11px] font-bold text-[#67E8F9]">
              {activeScenario === "stop" ? "IDLE" : `ACTIVE: ${activeScenario.toUpperCase()}`}
            </Text>
          </View>
          <View className="flex-row flex-wrap gap-1.5">
            {SIM_SCENARIOS.map((item) => {
              const selected = activeScenario === item.id;
              const isStop = item.id === "stop";
              return (
                <Pressable
                  key={item.id}
                  onPress={() => onSimulate(item.id)}
                  disabled={controlDisabled}
                  accessibilityRole="button"
                  accessibilityLabel={`Run ${item.label} simulation scenario`}
                  className="min-h-[32px] flex-row items-center gap-1 rounded-lg border px-2.5 py-1"
                  style={{
                    opacity: controlDisabled ? 0.5 : 1,
                    backgroundColor: selected
                      ? `${item.accent}26`
                      : "rgba(15, 23, 42, 0.72)",
                    borderColor: selected ? item.accent : "#334155",
                  }}
                >
                  {isStop ? (
                    <Square size={11} color={selected ? item.accent : "#94A3B8"} />
                  ) : (
                    <Play size={11} color={selected ? item.accent : "#CBD5E1"} />
                  )}
                  <Text
                    className="text-xs font-bold"
                    style={{ color: selected ? item.accent : "#E2E8F0" }}
                  >
                    {item.label}
                  </Text>
                </Pressable>
              );
            })}
          </View>
        </View>
      ) : null}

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
