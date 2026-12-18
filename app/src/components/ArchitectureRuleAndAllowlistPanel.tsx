import React, { useState } from "react";
import { Pressable, Text, TextInput, View, useWindowDimensions } from "react-native";
import { useQuery } from "@tanstack/react-query";
import { LinearGradient } from "expo-linear-gradient";
import { Plus, ShieldOff, Trash2 } from "lucide-react-native";
import {
  createAllowlistRule,
  deleteAllowlistRule,
  fetchAllowlistRules,
} from "@/lib/api";
import { SOC_COLORS, SURFACE_NESTED_STYLE } from "@/lib/theme";
import type { AttackFamily } from "@/types/nids";

interface ArchitectureRuleAndAllowlistPanelProps {
  isFocused: boolean;
  isReadOnly: boolean;
  onRequestLogin: () => void;
}

const FAMILY_OPTIONS: (AttackFamily | "ANY")[] = [
  "ANY",
  "DoS",
  "Probe",
  "R2L",
  "U2R",
  "Anomaly",
];

export default function ArchitectureRuleAndAllowlistPanel({
  isFocused,
  isReadOnly,
  onRequestLogin,
}: ArchitectureRuleAndAllowlistPanelProps) {
  const { width } = useWindowDimensions();
  const isWide = width >= 920;

  const [srcIp, setSrcIp] = useState("");
  const [dstPort, setDstPort] = useState("");
  const [attackFamily, setAttackFamily] = useState<AttackFamily | "ANY">("ANY");
  const [reason, setReason] = useState("Trusted internal scanner");
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const allowlistQuery = useQuery({
    queryKey: ["allowlist-rules"],
    queryFn: fetchAllowlistRules,
    refetchInterval: 15000,
    enabled: isFocused,
  });

  const handleAddRule = async () => {
    if (isReadOnly) {
      onRequestLogin();
      return;
    }
    const cleanIp = srcIp.trim();
    if (!cleanIp) {
      setStatusMessage("Enter a valid IPv4/IPv6 source address.");
      return;
    }
    let parsedPort: number | null = null;
    if (dstPort.trim()) {
      const n = Number(dstPort.trim());
      if (!Number.isInteger(n) || n < 1 || n > 65535) {
        setStatusMessage("Destination port must be between 1 and 65535.");
        return;
      }
      parsedPort = n;
    }

    setIsSubmitting(true);
    setStatusMessage(null);
    try {
      await createAllowlistRule({
        src_ip: cleanIp,
        dst_port: parsedPort,
        attack_family: attackFamily === "ANY" ? null : attackFamily,
        reason: reason.trim() || "Trusted endpoint",
      });
      setSrcIp("");
      setDstPort("");
      setStatusMessage(`Added allowlist suppression for ${cleanIp}.`);
      void allowlistQuery.refetch();
    } catch (err) {
      setStatusMessage(
        err instanceof Error ? err.message : "Failed to create allowlist rule."
      );
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleDeleteRule = async (id: string) => {
    if (isReadOnly) {
      onRequestLogin();
      return;
    }
    setStatusMessage(null);
    try {
      await deleteAllowlistRule(id);
      setStatusMessage("Removed allowlist suppression rule.");
      void allowlistQuery.refetch();
    } catch (err) {
      setStatusMessage(
        err instanceof Error ? err.message : "Failed to delete allowlist rule."
      );
    }
  };

  const items = allowlistQuery.data?.items ?? [];

  return (
    <LinearGradient
      colors={["rgba(11, 16, 29, 0.95)", "rgba(7, 11, 20, 0.98)"]}
      style={{
        borderColor: SOC_COLORS.borderSubtle,
        borderTopColor: SOC_COLORS.borderSpecularTop,
      }}
      className="rounded-2xl border p-4"
    >
      <View className="flex-row flex-wrap items-center justify-between gap-2">
        <View className="flex-row items-center gap-2">
          <ShieldOff size={18} color="#FCD34D" />
          <Text className="text-[15px] font-bold text-[#F8FAFC]">
            Allowlist False-Positive Suppression Manager
          </Text>
        </View>
        <Text className="font-mono text-xs font-bold text-[#CBD5E1]">
          {items.length} active {items.length === 1 ? "rule" : "rules"}
        </Text>
      </View>

      <Text className="mt-1.5 text-xs leading-5 text-[#CBD5E1]">
        Suppress benign scanners, monitoring probes, or trusted internal hosts without
        disabling detection globally. Matching flows skip alert persistence.
      </Text>

      {/* Add Allowlist Form */}
      <View
        style={SURFACE_NESTED_STYLE}
        className="mt-3 gap-2.5 rounded-xl border p-3.5"
      >
        <View className={isWide ? "flex-row items-center gap-2.5" : "gap-2.5"}>
          <TextInput
            value={srcIp}
            onChangeText={setSrcIp}
            placeholder="Source IP (e.g. 192.168.1.50)"
            placeholderTextColor="#64748B"
            editable={!isReadOnly}
            className="flex-1 rounded-lg border border-[#334155] bg-[#040812] px-3 py-2 font-mono text-xs text-[#F8FAFC]"
          />
          <TextInput
            value={dstPort}
            onChangeText={setDstPort}
            placeholder="Dst Port (optional)"
            placeholderTextColor="#64748B"
            keyboardType="numeric"
            editable={!isReadOnly}
            className="w-40 rounded-lg border border-[#334155] bg-[#040812] px-3 py-2 font-mono text-xs text-[#F8FAFC]"
          />
          <TextInput
            value={reason}
            onChangeText={setReason}
            placeholder="Suppression reason"
            placeholderTextColor="#64748B"
            editable={!isReadOnly}
            className="flex-[1.2] rounded-lg border border-[#334155] bg-[#040812] px-3 py-2 text-xs text-[#F8FAFC]"
          />
        </View>

        <View className="flex-row flex-wrap items-center justify-between gap-2">
          <View className="flex-row flex-wrap items-center gap-1.5">
            <Text className="mr-1 font-mono text-[11px] font-bold text-[#94A3B8]">
              Family:
            </Text>
            {FAMILY_OPTIONS.map((fam) => {
              const selected = attackFamily === fam;
              return (
                <Pressable
                  key={fam}
                  onPress={() => setAttackFamily(fam)}
                  accessibilityRole="button"
                  className="rounded-lg border px-2 py-1"
                  style={{
                    backgroundColor: selected
                      ? "rgba(252, 211, 77, 0.16)"
                      : "#070B14",
                    borderColor: selected ? "#FCD34D" : SOC_COLORS.borderSubtle,
                  }}
                >
                  <Text
                    className="font-mono text-[11px] font-bold"
                    style={{ color: selected ? "#FCD34D" : "#CBD5E1" }}
                  >
                    {fam}
                  </Text>
                </Pressable>
              );
            })}
          </View>

          <Pressable
            onPress={() => void handleAddRule()}
            disabled={isSubmitting}
            accessibilityRole="button"
            accessibilityLabel="Add allowlist suppression rule"
            className="min-h-[34px] flex-row items-center gap-1.5 rounded-xl border border-[#FCD34D]/60 bg-[#FCD34D]/15 px-3 py-1.5"
            style={{ opacity: isSubmitting ? 0.6 : 1 }}
          >
            <Plus size={14} color="#FCD34D" />
            <Text className="text-xs font-bold text-[#FCD34D]">
              {isReadOnly ? "Admin Sign In to Add" : "Add Allowlist Rule"}
            </Text>
          </Pressable>
        </View>

        {statusMessage ? (
          <Text className="font-mono text-xs text-[#67E8F9]">{statusMessage}</Text>
        ) : null}
      </View>

      {/* Persisted Allowlist Table */}
      <View className="mt-3 gap-2">
        {items.length === 0 ? (
          <View
            style={SURFACE_NESTED_STYLE}
            className="rounded-xl border p-3"
          >
            <Text className="text-xs text-[#94A3B8]">
              No allowlist rules configured. All non-deduplicated rule/ML hits are persisted.
            </Text>
          </View>
        ) : (
          items.map((rule) => (
            <View
              key={rule.id}
              style={SURFACE_NESTED_STYLE}
              className="flex-row flex-wrap items-center justify-between gap-2 rounded-xl border px-3.5 py-2.5"
            >
              <View className="flex-1 gap-0.5">
                <View className="flex-row flex-wrap items-center gap-2">
                  <Text className="font-mono text-xs font-bold text-[#67E8F9]">
                    {rule.src_ip}
                  </Text>
                  <Text className="font-mono text-[11px] text-[#FCD34D]">
                    {rule.dst_port ? `Port ${rule.dst_port}` : "All Ports"} ·{" "}
                    {rule.attack_family ?? "All Families"}
                  </Text>
                </View>
                <Text className="text-xs text-[#CBD5E1]">{rule.reason}</Text>
              </View>

              <Pressable
                onPress={() => void handleDeleteRule(rule.id)}
                accessibilityRole="button"
                accessibilityLabel={`Delete allowlist rule for ${rule.src_ip}`}
                className="flex-row items-center gap-1 rounded-lg border border-[#EF4444]/50 bg-[#EF4444]/15 px-2.5 py-1.5"
              >
                <Trash2 size={13} color="#FCA5A5" />
                <Text className="text-[11px] font-bold text-[#FCA5A5]">Remove</Text>
              </Pressable>
            </View>
          ))
        )}
      </View>
    </LinearGradient>
  );
}
