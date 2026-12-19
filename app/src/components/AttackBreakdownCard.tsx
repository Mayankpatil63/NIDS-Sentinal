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
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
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
    label: "Flood Attack (DoS)",
    color: "#FCA5A5",
    barBg: "#EF4444",
    icon: Flame,
  },
  Probe: {
    label: "Port Scan (Probe)",
    color: "#FCD34D",
    barBg: "#F59E0B",
    icon: Scan,
  },
  R2L: {
    label: "Login / Web Attack (R2L)",
    color: "#67E8F9",
    barBg: "#06B6D4",
    icon: KeyRound,
  },
  U2R: {
    label: "Admin Takeover (U2R)",
    color: "#F0ABFC",
    barBg: "#D946EF",
    icon: UserCog,
  },
  Anomaly: {
    label: "Unusual Behavior",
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
    <View className={isWide ? "flex-row gap-3.5" : "gap-3.5"}>
      {/* Interactive Attack Family Breakdown */}
      <View
        style={SURFACE_CARD_STYLE}
        className={`soc-glass ${isWide ? "flex-1" : "w-full"} rounded-2xl border p-4`}
      >
        <View className="mb-3 flex-row items-center justify-between">
          <View className="flex-row items-center gap-2">
            <ShieldAlert size={18} color="#67E8F9" />
            <Text className="text-[15px] font-bold text-[#F8FAFC]">
              Types of Attacks Found
            </Text>
          </View>
          <Text className="text-xs font-semibold text-[#CBD5E1]">
            Tap any type to inspect
          </Text>
        </View>

        {familyRows.length === 0 ? (
          <View
            style={SURFACE_NESTED_STYLE}
            className="rounded-xl border border-dashed px-4 py-6"
          >
            <Text className="text-center text-[13px] leading-5 text-[#CBD5E1]">
              No attacks detected yet. When threats appear, they will be grouped
              here by attack type.
            </Text>
          </View>
        ) : (
          <View className="gap-2.5">
            {familyRows.map(({ family, count, pct, meta }) => {
              const Icon = meta.icon;
              const isSelected = selectedFamily === family;
              const matched = latestByFamily.get(family);
              return (
                <View
                  key={family}
                  className="gap-2 rounded-xl border p-3"
                  style={{
                    backgroundColor: isSelected
                      ? SOC_COLORS.bgSurfaceHover
                      : SOC_COLORS.bgNested,
                    borderColor: isSelected ? meta.barBg : SOC_COLORS.borderSubtle,
                  }}
                >
                  <Pressable
                    onPress={() =>
                      setSelectedFamily(isSelected ? null : family)
                    }
                    accessibilityRole="button"
                    accessibilityState={{ selected: isSelected }}
                    accessibilityLabel={`Inspect ${meta.label} family alerts (${count})`}
                    className="gap-2"
                  >
                    <View className="flex-row items-center justify-between">
                      <View className="flex-row items-center gap-2">
                        <Icon size={15} color={meta.color} />
                        <Text
                          className="text-[13px] font-bold"
                          style={{ color: meta.color }}
                        >
                          {meta.label}
                        </Text>
                      </View>
                      <Text className="font-mono text-[13px] font-bold text-[#F8FAFC]">
                        {count} ({pct}%)
                      </Text>
                    </View>
                    <View className="h-2.5 w-full overflow-hidden rounded-full bg-[#1E293B]">
                      <View
                        className="h-full rounded-full"
                        style={{
                          width: `${Math.max(6, pct)}%`,
                          backgroundColor: meta.barBg,
                        }}
                      />
                    </View>
                  </Pressable>
                  {isSelected && matched ? (
                    <View className="mt-1 flex-row items-center justify-between border-t border-[#334155] pt-2">
                      <Text className="font-mono text-xs text-[#E2E8F0]">
                        Latest: {matched.src_ip}:{matched.src_port} -&gt; :{matched.dst_port}
                      </Text>
                      <Pressable
                        onPress={() => onSelectAlert(matched)}
                        accessibilityRole="button"
                        accessibilityLabel={`Open latest ${meta.label} alert details`}
                        className="min-h-[30px] flex-row items-center gap-1 rounded-lg border border-[#22D3EE]/60 bg-[#06B6D4]/20 px-2.5 py-1"
                      >
                        <Text className="text-xs font-bold text-[#67E8F9]">
                          Inspect
                        </Text>
                        <ChevronRight size={13} color="#67E8F9" />
                      </Pressable>
                    </View>
                  ) : null}
                </View>
              );
            })}

            {selectedFamily && !selectedFamilyAlert ? (
              <Text className="text-xs text-[#CBD5E1]">
                Historical counts recorded for {selectedFamily}; newer live frames will appear here.
              </Text>
            ) : null}
          </View>
        )}
      </View>

      {/* Top Flagged Source IPs */}
      <View
        style={SURFACE_CARD_STYLE}
        className={`soc-glass ${isWide ? "flex-1" : "w-full"} rounded-2xl border p-4`}
      >
        <View className="mb-3 flex-row items-center justify-between">
          <View className="flex-row items-center gap-2">
            <Radar size={18} color="#FCD34D" />
            <Text className="text-[15px] font-bold text-[#F8FAFC]">
              Top Suspicious Sources
            </Text>
          </View>
          <Text className="text-xs font-semibold text-[#CBD5E1]">
            Tap source to inspect
          </Text>
        </View>

        {topSources.length === 0 ? (
          <View
            style={SURFACE_NESTED_STYLE}
            className="rounded-xl border border-dashed px-4 py-6"
          >
            <Text className="text-center text-[13px] leading-5 text-[#CBD5E1]">
              No suspicious devices or IP addresses spotted yet.
            </Text>
          </View>
        ) : (
          <View className="gap-2.5">
            {topSources.map((host) => {
              const sev = getSeverityVisual(host.latestAlert.severity);
              const SevIcon = sev.icon;
              return (
                <Pressable
                  key={host.ip}
                  onPress={() => onSelectAlert(host.latestAlert)}
                  accessibilityRole="button"
                  accessibilityLabel={`Inspect latest alert from ${host.ip}`}
                  style={SURFACE_NESTED_STYLE}
                  className="min-h-[44px] flex-row items-center justify-between rounded-xl border px-3.5 py-2.5"
                >
                  <View className="min-w-0 flex-1 flex-row items-center gap-2.5 pr-2">
                    <SevIcon size={15} color={sev.text} />
                    <Text
                      className="font-mono text-[13px] font-bold text-[#F8FAFC]"
                      numberOfLines={1}
                    >
                      {host.ip}
                    </Text>
                    <View
                      className="rounded-md border px-2 py-0.5"
                      style={{
                        backgroundColor: sev.bg,
                        borderColor: sev.border,
                      }}
                    >
                      <Text
                        className="text-xs font-bold"
                        style={{ color: sev.text }}
                      >
                        {host.topFamily}
                      </Text>
                    </View>
                  </View>

                  <Text className="font-mono text-[13px] font-bold text-[#67E8F9]">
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
