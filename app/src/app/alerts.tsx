import React, { useMemo, useState } from "react";
import {
  ActivityIndicator,
  FlatList,
  Linking,
  Platform,
  Pressable,
  Text,
  TextInput,
  View,
  useWindowDimensions,
} from "react-native";
import { useIsFocused } from "@react-navigation/native";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  BrainCircuit,
  ChartLine,
  ChevronDown,
  ChevronUp,
  Cpu,
  Database,
  Download,
  Layers,
  RefreshCw,
  Search,
  ShieldCheck,
  X,
} from "lucide-react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { AlertDetailSheet } from "@/components/AlertDetailSheet";
import { AlertFeedItem } from "@/components/AlertFeedItem";
import GlitchText from "@/components/GlitchText";
import {
  downloadAlertsCsv,
  fetchModelMetrics,
  fetchRecentAlerts,
  getExportCsvUrl,
} from "@/lib/api";
import {
  formatCompactNumber,
  formatDateTime,
  formatPercent,
} from "@/lib/format";
import { SEVERITY_CONFIG, SEVERITY_ORDER } from "@/lib/severity";
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import type { AlertItem, Severity } from "@/types/nids";

const FILTER_OPTIONS: ("ALL" | Severity)[] = ["ALL", ...SEVERITY_ORDER];
const PROTOCOL_OPTIONS = ["ALL", "TCP", "UDP", "ICMP"] as const;
type ProtocolFilter = (typeof PROTOCOL_OPTIONS)[number];
type SortMode = "newest" | "confidence" | "severity";
type BenchmarkKey = "rf_binary" | "rf_multi" | "cnn" | "isoforest";

const SEVERITY_RANK: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

export default function AlertsHistoryScreen() {
  const isFocused = useIsFocused();
  const { width } = useWindowDimensions();
  const isWide = width >= 900;
  const cardWidthStyle = { width: (isWide ? "24.2%" : "48.8%") as `${number}%` };

  const [severityFilter, setSeverityFilter] = useState<"ALL" | Severity>("ALL");
  const [protocolFilter, setProtocolFilter] = useState<ProtocolFilter>("ALL");
  const [sensorFilter, setSensorFilter] = useState<string>("ALL");
  const [sortMode, setSortMode] = useState<SortMode>("newest");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [selectedModel, setSelectedModel] = useState<BenchmarkKey | null>("cnn");
  const [showHeaderStats, setShowHeaderStats] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedAlert, setSelectedAlert] = useState<AlertItem | null>(null);

  const alertsQuery = useQuery({
    queryKey: ["historical-alerts", severityFilter, sensorFilter],
    queryFn: () =>
      fetchRecentAlerts({
        limit: 200,
        severity: severityFilter,
        sensor_id: sensorFilter,
      }),
    refetchInterval: autoRefresh && isFocused ? 15000 : false,
  });

  const sensorOptions = useMemo(() => {
    const ids = new Set<string>(["local-sensor"]);
    for (const item of alertsQuery.data ?? []) {
      if (item.sensor_id) ids.add(item.sensor_id);
    }
    if (sensorFilter !== "ALL") ids.add(sensorFilter);
    return ["ALL", ...Array.from(ids).sort()];
  }, [alertsQuery.data, sensorFilter]);

  const metricsQuery = useQuery({
    queryKey: ["model-metrics"],
    queryFn: fetchModelMetrics,
    refetchInterval: autoRefresh && isFocused ? 30000 : false,
  });

  const filteredAlerts = useMemo(() => {
    const raw = alertsQuery.data ?? [];
    const q = searchQuery.trim().toLowerCase();

    const filtered = raw.filter((item) => {
      if (
        protocolFilter !== "ALL" &&
        item.protocol.toUpperCase() !== protocolFilter
      ) {
        return false;
      }
      if (!q) return true;
      const haystack = [
        item.src_ip,
        item.dst_ip,
        String(item.src_port),
        String(item.dst_port),
        item.protocol,
        item.service,
        item.attack_family,
        item.ml_prediction,
        item.rule_triggered ?? "",
        item.sensor_id ?? "",
        item.summary,
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });

    if (sortMode === "newest") {
      return filtered;
    }

    return [...filtered].sort((a, b) => {
      if (sortMode === "confidence") {
        return (b.ml_confidence ?? 0) - (a.ml_confidence ?? 0);
      }
      const rankDiff =
        (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
      if (rankDiff !== 0) return rankDiff;
      return (b.ml_confidence ?? 0) - (a.ml_confidence ?? 0);
    });
  }, [alertsQuery.data, protocolFilter, searchQuery, sortMode]);

  const handleSearchChange = (text: string) => {
    const cleaned = text.replace(/[\x00-\x1f\x7f]/g, "").slice(0, 128);
    setSearchQuery(cleaned);
  };

  const handleExportCsv = async () => {
    if (Platform.OS === "web") {
      try {
        await downloadAlertsCsv(severityFilter);
      } catch {
        // Ignore transient download errors
      }
      return;
    }
    const url = getExportCsvUrl(severityFilter);
    if (/^https?:\/\//i.test(url)) {
      await Linking.openURL(url);
    }
  };

  const metrics = metricsQuery.data;

  const headerElement = (
    <View className="gap-5 pb-3">
      {/* Unified Command Masthead + Auto-Sync, Refresh & Export */}
      <View
        style={SURFACE_CARD_STYLE}
        className="soc-glass overflow-hidden rounded-2xl border"
      >
        <View className="flex-row flex-wrap items-center justify-between gap-3 px-4 py-3.5">
          <Pressable
            onPress={() => setShowHeaderStats((prev) => !prev)}
            accessibilityRole="button"
            accessibilityState={{ expanded: showHeaderStats }}
            accessibilityLabel="Toggle SQLite storage and dataset sync diagnostics"
            className="flex-row items-center gap-3.5 rounded-xl border border-transparent pr-2"
          >
            <View
              className="h-12 w-12 items-center justify-center rounded-xl border border-[#22D3EE]/55"
              style={{ backgroundColor: "#020408" }}
            >
              <Database size={22} color="#67E8F9" />
            </View>
            <View>
              <View className="flex-row items-center gap-2">
                <Text className="text-[22px] font-black tracking-wide text-[#F8FAFC]">
                  PAST ALERTS &amp; AI ACCURACY
                </Text>
                {showHeaderStats ? (
                  <ChevronUp size={15} color="#67E8F9" />
                ) : (
                  <ChevronDown size={15} color="#CBD5E1" />
                )}
              </View>
              <Text className="mt-0.5 text-[13px] font-medium text-[#CBD5E1]">
                Search past security alerts and check how accurate the AI models are
              </Text>
            </View>
          </Pressable>

          <View className="flex-row flex-wrap items-center gap-2">
            <Pressable
              onPress={() => setAutoRefresh((prev) => !prev)}
              accessibilityRole="button"
              accessibilityState={{ selected: autoRefresh }}
              accessibilityLabel={`Toggle automatic history refresh, currently ${autoRefresh ? "on" : "paused"}`}
              className="min-h-[38px] flex-row items-center gap-1.5 rounded-xl border px-3.5 py-1.5"
              style={{
                backgroundColor: autoRefresh
                  ? "rgba(16, 185, 129, 0.18)"
                  : SOC_COLORS.bgNested,
                borderColor: autoRefresh
                  ? SOC_COLORS.borderActiveEmerald
                  : SOC_COLORS.borderSubtle,
              }}
            >
              <Activity size={14} color={autoRefresh ? "#6EE7B7" : "#CBD5E1"} />
              <Text
                className="text-xs font-bold"
                style={{ color: autoRefresh ? "#6EE7B7" : "#E2E8F0" }}
              >
                {autoRefresh ? "Auto 15s" : "Sync Paused"}
              </Text>
            </Pressable>

            <Pressable
              onPress={() => {
                void alertsQuery.refetch();
                void metricsQuery.refetch();
              }}
              accessibilityRole="button"
              accessibilityLabel="Refresh historical alerts and model metrics"
              style={SURFACE_NESTED_STYLE}
              className="min-h-[38px] flex-row items-center gap-1.5 rounded-xl border px-3.5 py-1.5"
            >
              <RefreshCw size={14} color="#E2E8F0" />
              <Text className="text-xs font-bold text-[#F8FAFC]">
                Refresh
              </Text>
            </Pressable>

            <Pressable
              onPress={() => void handleExportCsv()}
              accessibilityRole="button"
              accessibilityLabel="Export alerts as CSV"
              className="min-h-[38px] flex-row items-center gap-1.5 rounded-xl border border-[#22D3EE]/70 bg-[#06B6D4]/25 px-4 py-1.5"
            >
              <Download size={14} color="#67E8F9" />
              <Text className="text-xs font-bold text-[#67E8F9]">
                Export CSV
              </Text>
            </Pressable>
          </View>
        </View>

        {showHeaderStats ? (
          <View className="flex-row flex-wrap items-center justify-between gap-2 border-t border-[#334155] bg-[#060912]/90 px-4 py-2.5">
            <Text className="font-mono text-xs font-bold text-[#67E8F9]">
              Loaded Records: {(alertsQuery.data ?? []).length} · Filtered: {filteredAlerts.length}
            </Text>
            <Text className="font-mono text-xs text-[#CBD5E1]">
              Store: backend/nids_sentinel.db (async aiosqlite)
            </Text>
          </View>
        ) : null}
      </View>

      {/* Unified 4-Cell ML / DL Benchmark Strip */}
      <View
        style={SURFACE_CARD_STYLE}
        className="soc-glass overflow-hidden rounded-2xl border"
      >
        <View className="flex-row flex-wrap items-center justify-between gap-2 border-b border-[#1E293B] px-4 py-3">
          <View className="flex-row items-center gap-2">
            <BrainCircuit size={17} color="#6EE7B7" />
            <Text className="text-[15px] font-bold text-[#F8FAFC]">
              AI Model Accuracy
            </Text>
          </View>
          {metrics ? (
            <Text className="text-xs font-medium text-[#CBD5E1]">
              Last trained {formatDateTime(metrics.trained_at)} · Tap any card for details
            </Text>
          ) : null}
        </View>

        {metricsQuery.isLoading ? (
          <View className="flex-row items-center gap-2 p-4">
            <ActivityIndicator size="small" color="#22D3EE" />
            <Text className="text-[13px] text-[#CBD5E1]">
              Loading ML/DL evaluation metrics...
            </Text>
          </View>
        ) : metricsQuery.isError || !metrics ? (
          <View className="m-4 gap-1.5 rounded-xl border border-[#EF4444]/55 bg-[#060912] p-3.5">
            <GlitchText
              mode="slices"
              trigger="always"
              speed={0.85}
              intensity={0.4}
              offset={4}
              fontSize={13}
              fontWeight={700}
              color="#FCD34D"
              shadowColors={["#ef4444", "#06b6d4"]}
            >
              MODEL METRICS UNAVAILABLE
            </GlitchText>
            <Text className="text-[13px] font-medium text-[#FCD34D]">
              Ensure the backend is running and trained artifacts exist.
            </Text>
          </View>
        ) : (
          <>
            <View className={isWide ? "flex-row" : "flex-row flex-wrap"}>
              <Pressable
                onPress={() =>
                  setSelectedModel((prev) =>
                    prev === "rf_binary" ? null : "rf_binary"
                  )
                }
                accessibilityRole="button"
                accessibilityState={{ selected: selectedModel === "rf_binary" }}
                style={{
                  width: isWide ? "25%" : "50%",
                  borderTopWidth: 2,
                  borderTopColor: "#22D3EE",
                  borderRightWidth: 1,
                  borderRightColor: SOC_COLORS.borderSubtle,
                  borderBottomWidth: isWide ? 0 : 1,
                  borderBottomColor: SOC_COLORS.borderSubtle,
                  backgroundColor:
                    selectedModel === "rf_binary"
                      ? "rgba(6, 182, 212, 0.12)"
                      : "transparent",
                }}
                className="p-4"
              >
                <View className="flex-row items-center justify-between">
                  <Text className="text-xs font-bold uppercase text-[#CBD5E1]">
                    Threat vs Safe
                  </Text>
                  <Cpu size={16} color="#67E8F9" />
                </View>
                <Text
                  style={{ fontVariant: ["tabular-nums"] }}
                  className="mt-2 text-[28px] font-black text-[#67E8F9]"
                >
                  {formatPercent(metrics.binary_accuracy)}
                </Text>
                <Text className="mt-1 text-xs font-medium text-[#CBD5E1]">
                  Spots dangerous traffic (RF)
                </Text>
              </Pressable>

              <Pressable
                onPress={() =>
                  setSelectedModel((prev) =>
                    prev === "rf_multi" ? null : "rf_multi"
                  )
                }
                accessibilityRole="button"
                accessibilityState={{ selected: selectedModel === "rf_multi" }}
                style={{
                  width: isWide ? "25%" : "50%",
                  borderTopWidth: 2,
                  borderTopColor: "#10B981",
                  borderRightWidth: isWide ? 1 : 0,
                  borderRightColor: SOC_COLORS.borderSubtle,
                  borderBottomWidth: isWide ? 0 : 1,
                  borderBottomColor: SOC_COLORS.borderSubtle,
                  backgroundColor:
                    selectedModel === "rf_multi"
                      ? "rgba(16, 185, 129, 0.12)"
                      : "transparent",
                }}
                className="p-4"
              >
                <View className="flex-row items-center justify-between">
                  <Text className="text-xs font-bold uppercase text-[#CBD5E1]">
                    Attack Type
                  </Text>
                  <ChartLine size={16} color="#6EE7B7" />
                </View>
                <Text
                  style={{ fontVariant: ["tabular-nums"] }}
                  className="mt-2 text-[28px] font-black text-[#6EE7B7]"
                >
                  {formatPercent(metrics.multiclass_accuracy)}
                </Text>
                <Text className="mt-1 text-xs font-medium text-[#CBD5E1]">
                  Names the attack kind (F1: {formatPercent(metrics.multiclass_f1)})
                </Text>
              </Pressable>

              <Pressable
                onPress={() =>
                  setSelectedModel((prev) => (prev === "cnn" ? null : "cnn"))
                }
                accessibilityRole="button"
                accessibilityState={{ selected: selectedModel === "cnn" }}
                style={{
                  width: isWide ? "25%" : "50%",
                  borderTopWidth: 2,
                  borderTopColor: "#38BDF8",
                  borderRightWidth: 1,
                  borderRightColor: SOC_COLORS.borderSubtle,
                  backgroundColor:
                    selectedModel === "cnn"
                      ? "rgba(56, 189, 248, 0.12)"
                      : "transparent",
                }}
                className="p-4"
              >
                <View className="flex-row items-center justify-between">
                  <Text className="text-xs font-bold uppercase text-[#CBD5E1]">
                    Deep Learning
                  </Text>
                  <Layers size={16} color="#38BDF8" />
                </View>
                <Text
                  style={{ fontVariant: ["tabular-nums"] }}
                  className="mt-2 text-[28px] font-black text-[#F8FAFC]"
                >
                  {formatPercent(metrics.cnn_accuracy)}
                </Text>
                <Text className="mt-1 text-xs font-medium text-[#CBD5E1]">
                  Finds complex patterns (1D-CNN)
                </Text>
              </Pressable>

              <Pressable
                onPress={() =>
                  setSelectedModel((prev) =>
                    prev === "isoforest" ? null : "isoforest"
                  )
                }
                accessibilityRole="button"
                accessibilityState={{ selected: selectedModel === "isoforest" }}
                style={{
                  width: isWide ? "25%" : "50%",
                  borderTopWidth: 2,
                  borderTopColor: "#F59E0B",
                  backgroundColor:
                    selectedModel === "isoforest"
                      ? "rgba(245, 158, 11, 0.12)"
                      : "transparent",
                }}
                className="p-4"
              >
                <View className="flex-row items-center justify-between">
                  <Text className="text-xs font-bold uppercase text-[#CBD5E1]">
                    Unusual Behavior
                  </Text>
                  <BrainCircuit size={16} color="#FCD34D" />
                </View>
                <Text
                  style={{ fontVariant: ["tabular-nums"] }}
                  className="mt-2 text-[28px] font-black text-[#FCD34D]"
                >
                  {metrics.isolation_forest_auc !== undefined
                    ? formatPercent(metrics.isolation_forest_auc)
                    : formatPercent(metrics.isolation_forest_contamination)}
                </Text>
                <Text className="mt-1 text-xs font-medium text-[#CBD5E1]">
                  Catches brand-new threats (ROC-AUC)
                </Text>
              </Pressable>
            </View>

            <View className="border-t border-[#1E293B] bg-[#060912]/90 px-4 py-3">
              {selectedModel ? (
                <View className="mb-2">
                  {selectedModel === "rf_binary" ? (
                    <Text className="font-mono text-[13px] font-semibold text-[#67E8F9]">
                      RF Binary · Val: {formatPercent(metrics.binary_accuracy)} · Holdout:{" "}
                      {metrics.holdout_binary_accuracy !== undefined
                        ? formatPercent(metrics.holdout_binary_accuracy)
                        : "N/A"}{" "}
                      · Fusion weight: 0.40
                    </Text>
                  ) : selectedModel === "rf_multi" ? (
                    <Text className="font-mono text-[13px] font-semibold text-[#6EE7B7]">
                      RF Multiclass · Val: {formatPercent(metrics.multiclass_accuracy)} (F1{" "}
                      {formatPercent(metrics.multiclass_f1)}) · Holdout:{" "}
                      {metrics.holdout_multiclass_accuracy !== undefined
                        ? formatPercent(metrics.holdout_multiclass_accuracy)
                        : "N/A"}{" "}
                      · Classes: Normal, DoS, Probe, R2L, U2R
                    </Text>
                  ) : selectedModel === "cnn" ? (
                    <Text className="font-mono text-[13px] font-semibold text-[#67E8F9]">
                      PyTorch 1D-CNN · Val: {formatPercent(metrics.cnn_accuracy)} · Holdout Acc:{" "}
                      {metrics.holdout_cnn_accuracy !== undefined
                        ? formatPercent(metrics.holdout_cnn_accuracy)
                        : "N/A"}{" "}
                      · Holdout AUC:{" "}
                      {metrics.holdout_cnn_auc !== undefined
                        ? formatPercent(metrics.holdout_cnn_auc)
                        : "N/A"}{" "}
                      · Fusion weight: 0.60
                    </Text>
                  ) : (
                    <Text className="font-mono text-[13px] font-semibold text-[#FCD34D]">
                      Isolation Forest · Val AUC:{" "}
                      {metrics.isolation_forest_auc !== undefined
                        ? formatPercent(metrics.isolation_forest_auc)
                        : "N/A"}{" "}
                      · Holdout AUC:{" "}
                      {metrics.holdout_isolation_forest_auc !== undefined
                        ? formatPercent(metrics.holdout_isolation_forest_auc)
                        : "N/A"}{" "}
                      · Val FPR:{" "}
                      {metrics.isolation_forest_false_positive_rate !== undefined
                        ? formatPercent(metrics.isolation_forest_false_positive_rate)
                        : "N/A"}{" "}
                      · Contam: {formatPercent(metrics.isolation_forest_contamination)}
                    </Text>
                  )}
                </View>
              ) : null}

              <View className="flex-row flex-wrap gap-4">
                <Text className="text-xs text-[#CBD5E1]">
                  Features:{" "}
                  <Text className="font-bold text-[#F8FAFC]">
                    {metrics.feature_count}
                  </Text>
                </Text>
                <Text className="text-xs text-[#CBD5E1]">
                  Train Samples:{" "}
                  <Text className="font-bold text-[#F8FAFC]">
                    {formatCompactNumber(metrics.train_samples)}
                  </Text>
                </Text>
                <Text className="text-xs text-[#CBD5E1]">
                  Test Samples:{" "}
                  <Text className="font-bold text-[#F8FAFC]">
                    {formatCompactNumber(metrics.test_samples)}
                  </Text>
                </Text>
                {metrics.false_positive_rate !== undefined ? (
                  <Text className="text-xs text-[#CBD5E1]">
                    Val FPR:{" "}
                    <Text className="font-bold text-[#6EE7B7]">
                      {formatPercent(metrics.false_positive_rate)}
                    </Text>
                  </Text>
                ) : null}
                {metrics.precision !== undefined ? (
                  <Text className="text-xs text-[#CBD5E1]">
                    Precision:{" "}
                    <Text className="font-bold text-[#67E8F9]">
                      {formatPercent(metrics.precision)}
                    </Text>
                  </Text>
                ) : null}
                {metrics.recall !== undefined ? (
                  <Text className="text-xs text-[#CBD5E1]">
                    Recall:{" "}
                    <Text className="font-bold text-[#67E8F9]">
                      {formatPercent(metrics.recall)}
                    </Text>
                  </Text>
                ) : null}
                {metrics.holdout_false_positive_rate !== undefined ? (
                  <Text className="text-xs text-[#CBD5E1]">
                    Holdout FPR:{" "}
                    <Text className="font-bold text-[#FCD34D]">
                      {formatPercent(metrics.holdout_false_positive_rate)}
                    </Text>
                  </Text>
                ) : null}
                {metrics.dataset_source ? (
                  <Text className="text-xs text-[#CBD5E1]">
                    Dataset:{" "}
                    <Text className="font-bold text-[#67E8F9]">
                      {metrics.dataset_source}
                    </Text>
                  </Text>
                ) : null}
              </View>
            </View>
          </>
        )}
      </View>

      {/* Search, Severity, Protocol & Sort Bar */}
      <View
        style={SURFACE_CARD_STYLE}
        className="soc-glass gap-3 rounded-2xl border p-4"
      >
        <View
          style={{
            backgroundColor: SOC_COLORS.bgNested,
            borderColor: SOC_COLORS.borderStrong,
          }}
          className="min-h-[46px] flex-row items-center gap-2.5 rounded-xl border px-3.5"
        >
          <Search size={17} color="#CBD5E1" />
          <TextInput
            value={searchQuery}
            onChangeText={handleSearchChange}
            maxLength={128}
            placeholder="Search by IP address, port, attack type, or summary..."
            placeholderTextColor="#94A3B8"
            accessibilityLabel="Search historical alerts"
            style={{ fontSize: 15 }}
            className="flex-1 py-2.5 text-[#F8FAFC]"
          />
          {searchQuery.length > 0 ? (
            <Pressable
              onPress={() => setSearchQuery("")}
              accessibilityRole="button"
              accessibilityLabel="Clear search query"
              className="min-h-[38px] min-w-[38px] items-center justify-center rounded-lg"
            >
              <X size={16} color="#CBD5E1" />
            </Pressable>
          ) : null}
        </View>

        <View className="flex-row flex-wrap items-center justify-between gap-2.5">
          <View className="flex-row flex-wrap gap-2">
            {FILTER_OPTIONS.map((option) => {
              const isSelected = severityFilter === option;
              const visual =
                option === "ALL" ? null : SEVERITY_CONFIG[option];
              const Icon = visual?.icon;

              return (
                <Pressable
                  key={option}
                  onPress={() => setSeverityFilter(option)}
                  accessibilityRole="button"
                  accessibilityState={{ selected: isSelected }}
                  accessibilityLabel={`Filter alert history by ${option}`}
                  className="min-h-[38px] flex-row items-center gap-1.5 rounded-xl border px-3.5 py-1.5"
                  style={{
                    backgroundColor: isSelected
                      ? visual?.bg ?? "rgba(6, 182, 212, 0.22)"
                      : SOC_COLORS.bgNested,
                    borderColor: isSelected
                      ? visual?.accent ?? SOC_COLORS.borderActiveCyan
                      : SOC_COLORS.borderSubtle,
                  }}
                >
                  {Icon ? (
                    <Icon
                      size={14}
                      color={isSelected ? visual?.text : "#CBD5E1"}
                    />
                  ) : null}
                  <Text
                    className="text-xs font-bold tracking-wide"
                    style={{
                      color: isSelected
                        ? visual?.text ?? "#67E8F9"
                        : "#E2E8F0",
                    }}
                  >
                    {option}
                  </Text>
                </Pressable>
              );
            })}
          </View>

          <Text className="text-[13px] font-semibold text-[#CBD5E1]">
            {filteredAlerts.length} matching records
          </Text>
        </View>

        {/* Interactive Protocol Filter + Sort Order Row */}
        <View className="flex-row flex-wrap items-center justify-between gap-2.5 border-t border-[#334155] pt-3">
          <View className="flex-row flex-wrap items-center gap-2">
            <Text className="mr-1 text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
              Protocol
            </Text>
            {PROTOCOL_OPTIONS.map((proto) => {
              const selected = protocolFilter === proto;
              return (
                <Pressable
                  key={proto}
                  onPress={() => setProtocolFilter(proto)}
                  accessibilityRole="button"
                  accessibilityState={{ selected }}
                  className="min-h-[34px] justify-center rounded-lg border px-3 py-1"
                  style={{
                    backgroundColor: selected
                      ? "rgba(6, 182, 212, 0.22)"
                      : SOC_COLORS.bgNested,
                    borderColor: selected
                      ? SOC_COLORS.borderActiveCyan
                      : SOC_COLORS.borderSubtle,
                  }}
                >
                  <Text
                    className="font-mono text-xs font-bold"
                    style={{ color: selected ? "#67E8F9" : "#E2E8F0" }}
                  >
                    {proto}
                  </Text>
                </Pressable>
              );
            })}
          </View>

          <View className="flex-row flex-wrap items-center gap-2">
            <Text className="mr-1 text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
              Sensor
            </Text>
            {sensorOptions.map((sid) => {
              const selected = sensorFilter === sid;
              return (
                <Pressable
                  key={sid}
                  onPress={() => setSensorFilter(sid)}
                  accessibilityRole="button"
                  accessibilityState={{ selected }}
                  className="min-h-[34px] justify-center rounded-lg border px-3 py-1"
                  style={{
                    backgroundColor: selected
                      ? "rgba(6, 182, 212, 0.22)"
                      : SOC_COLORS.bgNested,
                    borderColor: selected
                      ? SOC_COLORS.borderActiveCyan
                      : SOC_COLORS.borderSubtle,
                  }}
                >
                  <Text
                    className="font-mono text-xs font-bold"
                    style={{ color: selected ? "#67E8F9" : "#E2E8F0" }}
                  >
                    {sid}
                  </Text>
                </Pressable>
              );
            })}
          </View>

          <View className="flex-row flex-wrap items-center gap-2">
            <Text className="mr-1 text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
              Sort
            </Text>
            {([
              { id: "newest", label: "Newest" },
              { id: "confidence", label: "Confidence" },
              { id: "severity", label: "Severity" },
            ] as const).map((s) => {
              const selected = sortMode === s.id;
              return (
                <Pressable
                  key={s.id}
                  onPress={() => setSortMode(s.id)}
                  accessibilityRole="button"
                  accessibilityState={{ selected }}
                  className="min-h-[34px] justify-center rounded-lg border px-3 py-1"
                  style={{
                    backgroundColor: selected
                      ? "rgba(16, 185, 129, 0.20)"
                      : SOC_COLORS.bgNested,
                    borderColor: selected
                      ? SOC_COLORS.borderActiveEmerald
                      : SOC_COLORS.borderSubtle,
                  }}
                >
                  <Text
                    className="text-xs font-bold"
                    style={{ color: selected ? "#6EE7B7" : "#E2E8F0" }}
                  >
                    {s.label}
                  </Text>
                </Pressable>
              );
            })}
          </View>
        </View>
      </View>
    </View>
  );

  const renderEmpty = () => {
    if (alertsQuery.isLoading) {
      return (
        <View className="items-center justify-center rounded-xl border border-[#1F2937] bg-[#111827] py-12">
          <ActivityIndicator size="small" color="#06B6D4" />
          <Text className="mt-3 text-xs text-[#9CA3AF]">
            Fetching persisted alerts...
          </Text>
        </View>
      );
    }

    if (alertsQuery.isError) {
      return (
        <View className="items-center justify-center rounded-xl border border-[#EF4444]/40 bg-[#111827] px-6 py-10">
          <GlitchText
            mode="slices"
            trigger="always"
            speed={0.8}
            intensity={0.45}
            offset={5}
            fontSize={14}
            fontWeight={700}
            color="#FCA5A5"
            shadowColors={["#ef4444", "#06b6d4"]}
          >
            Failed to Load Alert History
          </GlitchText>
          <Text className="mt-1.5 text-center text-xs text-[#9CA3AF]">
            {alertsQuery.error instanceof Error
              ? alertsQuery.error.message
              : "Backend API unreachable."}
          </Text>
        </View>
      );
    }

    return (
      <View
        style={{ backgroundColor: "rgba(13, 20, 36, 0.84)" }}
        className="items-center justify-center rounded-2xl border border-dashed border-[#1E293B] px-6 py-10"
      >
        <ShieldCheck size={28} color="#10B981" />
        <Text className="mt-3 text-sm font-bold text-[#F9FAFB]">
          No Matching Historical Alerts
        </Text>
        <Text className="mt-1 text-center text-xs text-[#9CA3AF]">
          Adjust your search query or severity filter. Real-time detections from
          Live Monitor are stored here.
        </Text>
      </View>
    );
  };

  return (
    <SafeAreaView
      edges={["top"]}
      pointerEvents={isFocused ? "auto" : "none"}
      style={{
        flex: 1,
        backgroundColor: "transparent",
        display: isFocused ? "flex" : "none",
      }}
      className="flex-1"
    >
      <FlatList<AlertItem>
        data={filteredAlerts}
        keyExtractor={(item) => item.id}
        renderItem={({ item }) => (
          <AlertFeedItem alert={item} onPress={setSelectedAlert} />
        )}
        ListHeaderComponent={headerElement}
        ListEmptyComponent={renderEmpty}
        contentContainerStyle={{
          paddingHorizontal: 16,
          paddingTop: 12,
          paddingBottom: 28,
          maxWidth: 1280,
          width: "100%",
          alignSelf: "center",
        }}
        initialNumToRender={15}
        maxToRenderPerBatch={20}
        windowSize={7}
      />

      <AlertDetailSheet
        alert={selectedAlert}
        onClose={() => setSelectedAlert(null)}
        onAlertUpdated={(updated) => {
          setSelectedAlert(updated);
          void alertsQuery.refetch();
        }}
      />
    </SafeAreaView>
  );
}
