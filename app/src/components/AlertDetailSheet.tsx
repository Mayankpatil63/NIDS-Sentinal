import React, { useEffect, useState } from "react";
import {
  Modal,
  Platform,
  Pressable,
  ScrollView,
  Text,
  View,
} from "react-native";
import {
  BrainCircuit,
  Check,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Cpu,
  Layers,
  Network,
  Shield,
  X,
} from "lucide-react-native";
import {
  formatDateTime,
  formatFeatureLabel,
  formatPercent,
} from "@/lib/format";
import { getSeverityVisual } from "@/lib/severity";
import type { AlertItem } from "@/types/nids";

interface AlertDetailSheetProps {
  alert: AlertItem | null;
  onClose: () => void;
}

export function AlertDetailSheet({ alert, onClose }: AlertDetailSheetProps) {
  const [copiedKey, setCopiedKey] = useState<"ip" | "json" | null>(null);
  const [featuresExpanded, setFeaturesExpanded] = useState(true);

  useEffect(() => {
    setCopiedKey(null);
  }, [alert?.id]);

  useEffect(() => {
    if (!alert || Platform.OS !== "web" || typeof window === "undefined") {
      return;
    }
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [alert, onClose]);

  const handleCopy = async (kind: "ip" | "json", text: string) => {
    if (
      Platform.OS === "web" &&
      typeof navigator !== "undefined" &&
      navigator.clipboard?.writeText
    ) {
      try {
        await navigator.clipboard.writeText(text);
        setCopiedKey(kind);
        setTimeout(() => setCopiedKey(null), 1600);
      } catch {
        // Ignore clipboard errors in restricted contexts
      }
    }
  };

  if (!alert) return null;

  const visual = getSeverityVisual(alert.severity);
  const SeverityIcon = visual.icon;
  const featureEntries = Object.entries(alert.flow_features ?? {});

  return (
    <Modal
      visible={Boolean(alert)}
      transparent
      animationType="fade"
      onRequestClose={onClose}
    >
      <View
        className="flex-1 justify-end bg-black/75 sm:items-center sm:justify-center sm:p-6"
        accessibilityViewIsModal
        accessibilityLabel="Alert packet and ML detection details"
      >
        {/* Backdrop Tap Target */}
        <Pressable
          onPress={onClose}
          accessibilityRole="button"
          accessibilityLabel="Dismiss alert details backdrop"
          className="absolute inset-0"
        />

        {/* Sheet Container */}
        <View
          style={{
            backgroundColor: "#0B101D",
            borderColor: "#475569",
          }}
          className="max-h-[88%] w-full max-w-2xl rounded-t-2xl border sm:rounded-2xl"
        >
          {/* Header */}
          <View className="flex-row items-center justify-between border-b border-[#1F2937] px-5 py-4">
            <View className="flex-1 flex-row flex-wrap items-center gap-2 pr-3">
              <View
                className="flex-row items-center gap-1.5 rounded-md border px-2.5 py-1"
                style={{
                  backgroundColor: visual.bg,
                  borderColor: visual.border,
                }}
              >
                <SeverityIcon size={14} color={visual.text} />
                <Text
                  className="text-xs font-bold"
                  style={{ color: visual.text }}
                >
                  {visual.label}
                </Text>
              </View>
              <Text className="text-base font-bold text-[#F9FAFB]">
                {alert.attack_family} Intrusion Detail
              </Text>
            </View>

            <View className="flex-row items-center gap-2">
              <Pressable
                onPress={() => void handleCopy("ip", alert.src_ip)}
                accessibilityRole="button"
                accessibilityLabel={`Copy source IP ${alert.src_ip}`}
                className="min-h-[36px] flex-row items-center gap-1 rounded-lg border border-[#1E293B] bg-[#060A14] px-2.5"
              >
                {copiedKey === "ip" ? (
                  <Check size={13} color="#6EE7B7" />
                ) : (
                  <Copy size={13} color="#67E8F9" />
                )}
                <Text className="text-[11px] font-semibold text-[#67E8F9]">
                  {copiedKey === "ip" ? "Copied IP" : "Copy IP"}
                </Text>
              </Pressable>

              <Pressable
                onPress={() => void handleCopy("json", JSON.stringify(alert, null, 2))}
                accessibilityRole="button"
                accessibilityLabel="Copy alert payload JSON"
                className="min-h-[36px] flex-row items-center gap-1 rounded-lg border border-[#1E293B] bg-[#060A14] px-2.5"
              >
                {copiedKey === "json" ? (
                  <Check size={13} color="#6EE7B7" />
                ) : (
                  <Copy size={13} color="#D1D5DB" />
                )}
                <Text className="text-[11px] font-semibold text-[#D1D5DB]">
                  {copiedKey === "json" ? "Copied JSON" : "JSON"}
                </Text>
              </Pressable>

              <Pressable
                onPress={onClose}
                accessibilityRole="button"
                accessibilityLabel="Close alert details"
                className="min-h-[36px] min-w-[36px] flex-row items-center justify-center gap-1 rounded-lg border border-[#1F2937] bg-[#090D16] px-2.5"
              >
                <X size={15} color="#D1D5DB" />
                <Text className="text-xs font-semibold text-[#D1D5DB]">
                  Close
                </Text>
              </Pressable>
            </View>
          </View>

          <ScrollView
            className="px-5 py-4"
            contentContainerStyle={{ paddingBottom: 24, gap: 16 }}
          >
            {/* Timestamp & Summary */}
            <View className="rounded-xl border border-[#1F2937] bg-[#090D16] p-3.5">
              <View className="flex-row flex-wrap items-center justify-between gap-2">
                <View className="flex-row items-center gap-1.5">
                  <Clock size={14} color="#9CA3AF" />
                  <Text className="font-mono text-xs text-[#D1D5DB]">
                    {formatDateTime(alert.timestamp)}
                  </Text>
                </View>
                <View className="rounded-md bg-[#1F2937] px-2 py-0.5">
                  <Text className="text-[11px] font-semibold uppercase text-[#67E8F9]">
                    Source: {alert.source_mode}
                  </Text>
                </View>
              </View>

              <Text className="mt-2.5 text-sm leading-5 text-[#F9FAFB]">
                {alert.summary || "Suspicious network flow flagged by NIDS."}
              </Text>
            </View>

            {/* 5-Tuple Endpoint Metadata */}
            <View className="rounded-xl border border-[#1F2937] bg-[#090D16] p-3.5">
              <View className="mb-2.5 flex-row items-center gap-1.5">
                <Network size={15} color="#06B6D4" />
                <Text className="text-xs font-bold uppercase tracking-wider text-[#9CA3AF]">
                  Network 5-Tuple
                </Text>
              </View>

              <View className="flex-row flex-wrap gap-3">
                <View className="min-w-[46%] flex-1 rounded-lg border border-[#1F2937] bg-[#111827] p-2.5">
                  <Text className="text-[11px] text-[#9CA3AF]">
                    Source Endpoint
                  </Text>
                  <Text className="mt-0.5 font-mono text-xs font-semibold text-[#F9FAFB]">
                    {alert.src_ip}:{alert.src_port}
                  </Text>
                </View>

                <View className="min-w-[46%] flex-1 rounded-lg border border-[#1F2937] bg-[#111827] p-2.5">
                  <Text className="text-[11px] text-[#9CA3AF]">
                    Destination Endpoint
                  </Text>
                  <Text className="mt-0.5 font-mono text-xs font-semibold text-[#F9FAFB]">
                    {alert.dst_ip}:{alert.dst_port}
                  </Text>
                </View>

                <View className="min-w-[46%] flex-1 rounded-lg border border-[#1F2937] bg-[#111827] p-2.5">
                  <Text className="text-[11px] text-[#9CA3AF]">
                    Protocol / Service
                  </Text>
                  <Text className="mt-0.5 text-xs font-semibold uppercase text-[#D1D5DB]">
                    {alert.protocol} / {alert.service || "unknown"}
                  </Text>
                </View>

                <View className="min-w-[46%] flex-1 rounded-lg border border-[#1F2937] bg-[#111827] p-2.5">
                  <Text className="text-[11px] text-[#9CA3AF]">Alert ID</Text>
                  <Text
                    className="mt-0.5 font-mono text-xs text-[#D1D5DB]"
                    numberOfLines={1}
                  >
                    {alert.id}
                  </Text>
                </View>
              </View>
            </View>

            {/* Detection Engine Scores */}
            <View className="rounded-xl border border-[#1F2937] bg-[#090D16] p-3.5">
              <View className="mb-3 flex-row items-center gap-1.5">
                <BrainCircuit size={15} color="#10B981" />
                <Text className="text-xs font-bold uppercase tracking-wider text-[#9CA3AF]">
                  Hybrid Detection Engine Breakdown
                </Text>
              </View>

              <View className="gap-3">
                {/* Signature Rule */}
                <View className="flex-row items-center justify-between rounded-lg border border-[#1F2937] bg-[#111827] px-3 py-2.5">
                  <View className="flex-row items-center gap-2">
                    <Shield size={15} color="#F59E0B" />
                    <Text className="text-xs font-semibold text-[#D1D5DB]">
                      Signature Rule
                    </Text>
                  </View>
                  <Text className="text-xs font-bold text-[#FCD34D]">
                    {alert.rule_triggered ?? "None triggered"}
                  </Text>
                </View>

                {/* Random Forest Classifier */}
                <View className="rounded-lg border border-[#1F2937] bg-[#111827] p-3">
                  <View className="flex-row items-center justify-between">
                    <View className="flex-row items-center gap-2">
                      <Cpu size={14} color="#06B6D4" />
                      <Text className="text-xs font-semibold text-[#D1D5DB]">
                        Random Forest ({alert.ml_prediction})
                      </Text>
                    </View>
                    <Text className="text-xs font-bold text-[#67E8F9]">
                      {formatPercent(alert.ml_confidence)}
                    </Text>
                  </View>
                  <View className="mt-2 h-2 overflow-hidden rounded-full bg-[#1F2937]">
                    <View
                      className="h-full rounded-full bg-[#06B6D4]"
                      style={{
                        width: `${Math.min(100, Math.max(4, (alert.ml_confidence <= 1 ? alert.ml_confidence * 100 : alert.ml_confidence)))}%`,
                      }}
                    />
                  </View>
                </View>

                {/* 1D-CNN Deep Learning */}
                <View className="rounded-lg border border-[#1F2937] bg-[#111827] p-3">
                  <View className="flex-row items-center justify-between">
                    <View className="flex-row items-center gap-2">
                      <Layers size={14} color="#10B981" />
                      <Text className="text-xs font-semibold text-[#D1D5DB]">
                        1D-CNN Sequence Confidence
                      </Text>
                    </View>
                    <Text className="text-xs font-bold text-[#6EE7B7]">
                      {formatPercent(alert.cnn_confidence)}
                    </Text>
                  </View>
                  <View className="mt-2 h-2 overflow-hidden rounded-full bg-[#1F2937]">
                    <View
                      className="h-full rounded-full bg-[#10B981]"
                      style={{
                        width: `${Math.min(100, Math.max(4, (alert.cnn_confidence <= 1 ? alert.cnn_confidence * 100 : alert.cnn_confidence)))}%`,
                      }}
                    />
                  </View>
                </View>

                {/* Isolation Forest Anomaly Score */}
                <View className="flex-row items-center justify-between rounded-lg border border-[#1F2937] bg-[#111827] px-3 py-2.5">
                  <Text className="text-xs font-semibold text-[#D1D5DB]">
                    Isolation Forest Anomaly Score
                  </Text>
                  <Text className="font-mono text-xs font-bold text-[#F9FAFB]">
                    {Number(alert.anomaly_score ?? 0).toFixed(4)}
                  </Text>
                </View>
              </View>
            </View>

            {/* Raw Flow Features */}
            <View className="rounded-xl border border-[#1F2937] bg-[#090D16] p-3.5">
              <Pressable
                onPress={() => setFeaturesExpanded((prev) => !prev)}
                accessibilityRole="button"
                accessibilityState={{ expanded: featuresExpanded }}
                accessibilityLabel="Toggle extracted flow features"
                className="mb-1 flex-row items-center justify-between"
              >
                <Text className="text-xs font-bold uppercase tracking-wider text-[#9CA3AF]">
                  Extracted Flow Features ({featureEntries.length})
                </Text>
                {featuresExpanded ? (
                  <ChevronUp size={15} color="#9CA3AF" />
                ) : (
                  <ChevronDown size={15} color="#9CA3AF" />
                )}
              </Pressable>

              {!featuresExpanded ? null : featureEntries.length === 0 ? (
                <Text className="text-xs text-[#9CA3AF]">
                  No raw flow feature attributes attached to this alert.
                </Text>
              ) : (
                <View className="flex-row flex-wrap gap-2">
                  {featureEntries.map(([key, value]) => (
                    <View
                      key={key}
                      className="min-w-[47%] flex-1 rounded-lg border border-[#1F2937] bg-[#111827] px-2.5 py-2"
                    >
                      <Text className="text-[11px] text-[#9CA3AF]">
                        {formatFeatureLabel(key)}
                      </Text>
                      <Text className="mt-0.5 font-mono text-xs font-semibold text-[#F9FAFB]">
                        {typeof value === "number" && !Number.isInteger(value)
                          ? value.toFixed(3)
                          : String(value)}
                      </Text>
                    </View>
                  ))}
                </View>
              )}
            </View>
          </ScrollView>
        </View>
      </View>
    </Modal>
  );
}
