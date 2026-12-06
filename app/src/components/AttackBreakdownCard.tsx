import React, { useMemo, useState } from "react";
import { Pressable, Text, View, useWindowDimensions } from "react-native";
import {
  ChevronRight,
  Flame,
  KeyRound,
  Radar,
  Scan,
  ShieldAlert,
  UserCog,
} from "lucide-react-native";
import type { ComponentType } from "react";
import { getSeverityVisual } from "@/lib/severity";
import type { AlertItem, TrafficStat } from "@/types/nids";

interface AttackBreakdownCardProps {
  alerts: AlertItem[];
  stats: TrafficStat | null;
  onSelectAlert: (alert: AlertItem) => void;
}

interface FamilyVisual {
  label: string;
  color: string;
  barBg: string;
  icon: ComponentType<{ size?: number; color?: string }>;
}

const FAMILY_META: Record<string, FamilyVisual> = {
  DoS: {
    label: "DoS / Flood",
    color: "#FCA5A5",
    barBg: "#EF4444",
    icon: Flame,
  },
  Probe: {
    label: "Probe / Scan",
    color: "#FCD34D",
    barBg: "#F59E0B",
    icon: Scan,
  },
  R2L: {
    label: "R2L Intrusion",
    color: "#67E8F9",
    barBg: "#06B6D4",
    icon: KeyRound,
  },
  U2R: {
    label: "U2R Escalation",
    color: "#F0ABFC",
    barBg: "#D946EF",
    icon: UserCog,
  },
  Anomaly: {
    label: "Zero-Day Anomaly",
    color: "#6EE7B7",
    barBg: "#10B981",
    icon: ShieldAlert,
  },
};

export function AttackBreakdownCard({
  alerts,
  stats,
  onSelectAlert,
}: AttackBreakdownCardProps) {
  const { width } = useWindowDimensions();
  const isWide = width >= 900;
  const [selectedFamily, setSelectedFamily] = useState<string | null>(null);

  const familyRows = useMemo(() => {
    const counts: Record<string, number> = {
      ...(stats?.family_counts ?? {}),
    };

    if (Object.keys(counts).length === 0 && alerts.length > 0) {
      for (const a of alerts) {
        const fam = a.attack_family || "Anomaly";
        if (fam !== "Normal") {
          counts[fam] = (counts[fam] ?? 0) + 1;
        }
      }
    }

    const entries = Object.entries(counts)
      .filter(([fam, cnt]) => fam !== "Normal" && cnt > 0)
      .sort((a, b) => b[1] - a[1]);

    const total = entries.reduce((acc, [, cnt]) => acc + cnt, 0);
    return entries.map(([family, count]) => ({
      family,
      count,
      pct: total > 0 ? Math.round((count / total) * 100) : 0,
      meta: FAMILY_META[family] ?? FAMILY_META.Anomaly,
    }));
  }, [alerts, stats?.family_counts]);

  const latestByFamily = useMemo(() => {
    const map = new Map<string, AlertItem>();
    for (const a of alerts) {
      const fam = a.attack_family || "Anomaly";
      if (!map.has(fam)) {
        map.set(fam, a);
      }
    }
    return map;
  }, [alerts]);

  const topSources = useMemo(() => {
    const byIp = new Map<
      string,
      {
        ip: string;
        count: number;
        latestAlert: AlertItem;
        topFamily: string;
      }
    >();

    for (const alert of alerts) {
      const existing = byIp.get(alert.src_ip);
      if (!existing) {
        byIp.set(alert.src_ip, {
          ip: alert.src_ip,
          count: 1,
          latestAlert: alert,
          topFamily: alert.attack_family,
        });
      } else {
        existing.count += 1;
      }
    }

    return Array.from(byIp.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, 5);
  }, [alerts]);

  const selectedFamilyAlert = selectedFamily
    ? latestByFamily.get(selectedFamily) ?? null
    : null;

  return (
    <View className={isWide ? "flex-row gap-3" : "gap-3"}>
      {/* Interactive Attack Family Breakdown */}
      <View
        style={{
          backgroundColor: "rgba(8, 12, 22, 0.88)",
          borderTopColor: "rgba(255, 255, 255, 0.08)",
        }}
        className={`${isWide ? "flex-1" : "w-full"} rounded-2xl border border-[#1E293B] p-4`}
      >
        <View className="mb-3 flex-row items-center justify-between">
          <View className="flex-row items-center gap-2">
            <ShieldAlert size={16} color="#22D3EE" />
            <Text className="text-sm font-bold text-[#F9FAFB]">
              Attack Family Breakdown
            </Text>
          </View>
          <Text className="text-xs text-[#9CA3AF]">
            Tap family to inspect
          </Text>
        </View>

        {familyRows.length === 0 ? (
          <View className="rounded-lg border border-dashed border-[#1E293B] bg-[#04070E]/75 px-3 py-6">
            <Text className="text-center text-xs text-[#9CA3AF]">
              No attack families detected yet. DoS, Probe, R2L, and U2R
              classifications will populate as live traffic is analyzed.
            </Text>
          </View>
        ) : (
          <View className="gap-2">
            {familyRows.map(({ family, count, pct, meta }) => {
              const Icon = meta.icon;
              const isSelected = selectedFamily === family;
              const matched = latestByFamily.get(family);
              return (
                <Pressable
                  key={family}
                  onPress={() =>
                    setSelectedFamily(isSelected ? null : family)
                  }
                  accessibilityRole="button"
                  accessibilityState={{ selected: isSelected }}
                  accessibilityLabel={`Inspect ${meta.label} family alerts (${count})`}
                  className="gap-1.5 rounded-xl border p-2.5"
                  style={{
                    backgroundColor: isSelected ? "#0B1324" : "#04070E",
                    borderColor: isSelected ? meta.barBg : "#1E293B",
                  }}
                >
                  <View className="flex-row items-center justify-between">
                    <View className="flex-row items-center gap-1.5">
                      <Icon size={13} color={meta.color} />
                      <Text
                        className="text-xs font-semibold"
                        style={{ color: meta.color }}
                      >
                        {meta.label}
                      </Text>
                    </View>
                    <Text className="font-mono text-xs text-[#D1D5DB]">
                      {count} ({pct}%)
                    </Text>
                  </View>
                  <View className="h-2 w-full overflow-hidden rounded-full bg-[#090D16]">
                    <View
                      className="h-full rounded-full"
                      style={{
                        width: `${Math.max(6, pct)}%`,
                        backgroundColor: meta.barBg,
                      }}
                    />
                  </View>
                  {isSelected && matched ? (
                    <View className="mt-1 flex-row items-center justify-between border-t border-[#1E293B] pt-1.5">
                      <Text className="font-mono text-[11px] text-[#94A3B8]">
                        Latest: {matched.src_ip}:{matched.src_port} -&gt; :{matched.dst_port}
                      </Text>
                      <Pressable
                        onPress={() => onSelectAlert(matched)}
                        accessibilityRole="button"
                        accessibilityLabel={`Open latest ${meta.label} alert details`}
                        className="flex-row items-center gap-1 rounded-md border border-[#06B6D4]/45 bg-[#06B6D4]/15 px-2 py-0.5"
                      >
                        <Text className="text-[10px] font-bold text-[#67E8F9]">
                          Inspect
                        </Text>
                        <ChevronRight size={11} color="#67E8F9" />
                      </Pressable>
                    </View>
                  ) : null}
                </Pressable>
              );
            })}

            {selectedFamily && !selectedFamilyAlert ? (
              <Text className="text-[11px] text-[#94A3B8]">
                Historical counts recorded for {selectedFamily}; newer live frames will appear here.
              </Text>
            ) : null}
          </View>
        )}
      </View>

      {/* Top Flagged Source IPs */}
      <View
        style={{
          backgroundColor: "rgba(8, 12, 22, 0.88)",
          borderTopColor: "rgba(255, 255, 255, 0.08)",
        }}
        className={`${isWide ? "flex-1" : "w-full"} rounded-2xl border border-[#1E293B] p-4`}
      >
        <View className="mb-3 flex-row items-center justify-between">
          <View className="flex-row items-center gap-2">
            <Radar size={16} color="#F59E0B" />
            <Text className="text-sm font-bold text-[#F9FAFB]">
              Top Flagged Source IPs
            </Text>
          </View>
          <Text className="text-xs text-[#9CA3AF]">
            Tap host to inspect
          </Text>
        </View>

        {topSources.length === 0 ? (
          <View className="rounded-lg border border-dashed border-[#1F2937] bg-[#090D16]/60 px-3 py-6">
            <Text className="text-center text-xs text-[#9CA3AF]">
              No suspicious source hosts observed in the current buffer.
            </Text>
          </View>
        ) : (
          <View className="gap-2">
            {topSources.map((host) => {
              const sev = getSeverityVisual(host.latestAlert.severity);
              const SevIcon = sev.icon;
              return (
                <Pressable
                  key={host.ip}
                  onPress={() => onSelectAlert(host.latestAlert)}
                  accessibilityRole="button"
                  accessibilityLabel={`Inspect latest alert from ${host.ip}`}
                  className="min-h-[40px] flex-row items-center justify-between rounded-lg border border-[#1F2937] bg-[#090D16] px-3 py-2"
                >
                  <View className="min-w-0 flex-1 flex-row items-center gap-2 pr-2">
                    <SevIcon size={14} color={sev.text} />
                    <Text
                      className="font-mono text-xs font-semibold text-[#F9FAFB]"
                      numberOfLines={1}
                    >
                      {host.ip}
                    </Text>
                    <View
                      className="rounded border px-1.5 py-0.5"
                      style={{
                        backgroundColor: sev.bg,
                        borderColor: sev.border,
                      }}
                    >
                      <Text
                        className="text-[10px] font-bold"
                        style={{ color: sev.text }}
                      >
                        {host.topFamily}
                      </Text>
                    </View>
                  </View>

                  <Text className="font-mono text-xs font-bold text-[#67E8F9]">
                    {host.count} hits
                  </Text>
                </Pressable>
              );
            })}
          </View>
        )}
      </View>
    </View>
  );
}
