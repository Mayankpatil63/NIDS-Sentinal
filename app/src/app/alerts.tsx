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
  const [sortMode, setSortMode] = useState<SortMode>("newest");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [selectedModel, setSelectedModel] = useState<BenchmarkKey | null>("cnn");
  const [showHeaderStats, setShowHeaderStats] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedAlert, setSelectedAlert] = useState<AlertItem | null>(null);

  const alertsQuery = useQuery({
    queryKey: ["historical-alerts", severityFilter],
    queryFn: () =>
      fetchRecentAlerts({
        limit: 200,
        severity: severityFilter,
      }),
    refetchInterval: autoRefresh && isFocused ? 15000 : false,
  });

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
    const url = getExportCsvUrl(severityFilter);
    if (!/^https?:\/\//i.test(url)) return;
    if (Platform.OS === "web" && typeof document !== "undefined") {
      const link = document.createElement("a");
      link.href = url;
      link.download = "nids_alerts.csv";
      link.rel = "noopener noreferrer";
      link.target = "_blank";
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      return;
    }
    await Linking.openURL(url);
  };

  const metrics = metricsQuery.data;

  const headerElement = (
    <View className="gap-4 pb-3">
      {/* Screen Header + Auto-Sync, Refresh & Export */}
      <View className="flex-row flex-wrap items-center justify-between gap-3 pt-1">
        <Pressable
          onPress={() => setShowHeaderStats((prev) => !prev)}
          accessibilityRole="button"
          accessibilityState={{ expanded: showHeaderStats }}
          accessibilityLabel="Toggle SQLite storage and dataset sync diagnostics"
          className="flex-row items-center gap-3 rounded-2xl border border-[#1E293B] px-3.5 py-2.5"
          style={{
            backgroundColor: "rgba(5, 8, 16, 0.94)",
            borderTopColor: "rgba(255, 255, 255, 0.08)",
          }}
        >
          <View
            className="h-10 w-10 items-center justify-center rounded-xl border border-[#06B6D4]/45"
            style={{ backgroundColor: "#020408" }}
          >
            <Database size={20} color="#22D3EE" />
          </View>
          <View>
            <View className="flex-row items-center gap-1.5">
              <Text className="text-lg font-extrabold tracking-wide text-[#F9FAFB]">
                Alert History & ML Benchmarks
              </Text>
              {showHeaderStats ? (
                <ChevronUp size={14} color="#67E8F9" />
              ) : (
                <ChevronDown size={14} color="#64748B" />
              )}
            </View>
            <Text className="text-xs text-[#9CA3AF]">
              Persisted SQLite audit log & NSL-KDD model evaluation
            </Text>
          </View>
        </Pressable>

        <View className="flex-row flex-wrap items-center gap-2">
          <Pressable
            onPress={() => setAutoRefresh((prev) => !prev)}
            accessibilityRole="button"
            accessibilityState={{ selected: autoRefresh }}
            accessibilityLabel={`Toggle automatic history refresh, currently ${autoRefresh ? "on" : "paused"}`}
            className="min-h-[40px] flex-row items-center gap-1.5 rounded-lg border px-3 py-2"
            style={{
              backgroundColor: autoRefresh
                ? "rgba(16, 185, 129, 0.14)"
                : "rgba(8, 12, 22, 0.9)",
              borderColor: autoRefresh
                ? "rgba(16, 185, 129, 0.48)"
                : "#1E293B",
            }}
          >
            <Activity size={14} color={autoRefresh ? "#6EE7B7" : "#94A3B8"} />
            <Text
              className="text-xs font-bold"
              style={{ color: autoRefresh ? "#6EE7B7" : "#CBD5E1" }}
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
            className="min-h-[40px] flex-row items-center gap-1.5 rounded-lg border border-[#1E293B] bg-[#080C16] px-3 py-2"
          >
            <RefreshCw size={14} color="#D1D5DB" />
            <Text className="text-xs font-semibold text-[#D1D5DB]">
              Refresh
            </Text>
          </Pressable>

          <Pressable
            onPress={() => void handleExportCsv()}
            accessibilityRole="button"
            accessibilityLabel="Export alerts as CSV"
            className="min-h-[40px] flex-row items-center gap-1.5 rounded-lg border border-[#06B6D4]/50 bg-[#06B6D4]/20 px-3.5 py-2"
          >
            <Download size={14} color="#67E8F9" />
            <Text className="text-xs font-bold text-[#67E8F9]">
              Export CSV
            </Text>
          </Pressable>
        </View>
      </View>

      {showHeaderStats ? (
        <View
          style={{
            backgroundColor: "rgba(8, 12, 22, 0.9)",
            borderTopColor: "rgba(255, 255, 255, 0.08)",
          }}
          className="flex-row flex-wrap items-center justify-between gap-2 rounded-2xl border border-[#06B6D4]/35 px-4 py-2.5"
        >
          <Text className="font-mono text-xs text-[#67E8F9]">
            Loaded Records: {(alertsQuery.data ?? []).length} · Filtered: {filteredAlerts.length}
          </Text>
          <Text className="font-mono text-xs text-[#94A3B8]">
            Store: backend/nids_sentinel.db (async aiosqlite)
          </Text>
        </View>
      ) : null}

      {/* Interactive ML / DL Model Benchmark Cards */}
      <View
        style={{
          backgroundColor: "rgba(8, 12, 22, 0.88)",
          borderTopColor: "rgba(255, 255, 255, 0.08)",
        }}
        className="gap-2.5 rounded-2xl border border-[#1E293B] p-4"
      >
        <View className="flex-row flex-wrap items-center justify-between gap-2">
          <View className="flex-row items-center gap-2">
            <BrainCircuit size={16} color="#10B981" />
            <Text className="text-sm font-bold text-[#F9FAFB]">
              Detection Model Benchmarks
            </Text>
          </View>
          {metrics ? (
            <Text className="text-xs text-[#9CA3AF]">
              Trained {formatDateTime(metrics.trained_at)} · Tap model to inspect
            </Text>
          ) : null}
        </View>

        {metricsQuery.isLoading ? (
          <View className="flex-row items-center gap-2 py-4">
            <ActivityIndicator size="small" color="#22D3EE" />
            <Text className="text-xs text-[#9CA3AF]">
              Loading ML/DL evaluation metrics...
            </Text>
          </View>
        ) : metricsQuery.isError || !metrics ? (
          <View className="gap-1 rounded-lg border border-[#EF4444]/35 bg-[#04070E] p-3">
            <GlitchText
              mode="slices"
              trigger="always"
              speed={0.85}
              intensity={0.4}
              offset={4}
              fontSize={12}
              fontWeight={700}
              color="#FCD34D"
              shadowColors={["#ef4444", "#06b6d4"]}
            >
              MODEL METRICS UNAVAILABLE
            </GlitchText>
            <Text className="text-xs font-medium text-[#FCD34D]">
              Ensure the backend is running and trained artifacts exist.
            </Text>
          </View>
        ) : (
          <>
            <View className="mt-1 flex-row flex-wrap justify-between gap-y-2.5">
              <Pressable
                onPress={() =>
                  setSelectedModel((prev) =>
                    prev === "rf_binary" ? null : "rf_binary"
                  )
                }
                accessibilityRole="button"
                accessibilityState={{ selected: selectedModel === "rf_binary" }}
                style={[
                  cardWidthStyle,
                  selectedModel === "rf_binary"
                    ? { borderColor: "#06B6D4", backgroundColor: "#071320" }
                    : undefined,
                ]}
                className="rounded-xl border border-[#1E293B] bg-[#04070E] p-3"
              >
                <View className="flex-row items-center justify-between">
                  <Text className="text-[11px] font-semibold uppercase text-[#9CA3AF]">
                    RF Binary Acc
                  </Text>
                  <Cpu size={14} color="#22D3EE" />
                </View>
                <Text className="mt-1.5 text-xl font-bold text-[#67E8F9]">
                  {formatPercent(metrics.binary_accuracy)}
                </Text>
                <Text className="mt-0.5 text-[11px] text-[#9CA3AF]">
                  Attack vs Normal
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
                style={[
                  cardWidthStyle,
                  selectedModel === "rf_multi"
                    ? { borderColor: "#10B981", backgroundColor: "#071A17" }
                    : undefined,
                ]}
                className="rounded-xl border border-[#1E293B] bg-[#04070E] p-3"
              >
                <View className="flex-row items-center justify-between">
                  <Text className="text-[11px] font-semibold uppercase text-[#9CA3AF]">
                    RF Multiclass
                  </Text>
                  <ChartLine size={14} color="#10B981" />
                </View>
                <Text className="mt-1.5 text-xl font-bold text-[#6EE7B7]">
                  {formatPercent(metrics.multiclass_accuracy)}
                </Text>
                <Text className="mt-0.5 text-[11px] text-[#9CA3AF]">
                  Macro F1: {formatPercent(metrics.multiclass_f1)}
                </Text>
              </Pressable>

              <Pressable
                onPress={() =>
                  setSelectedModel((prev) => (prev === "cnn" ? null : "cnn"))
                }
                accessibilityRole="button"
                accessibilityState={{ selected: selectedModel === "cnn" }}
                style={[
                  cardWidthStyle,
                  selectedModel === "cnn"
                    ? { borderColor: "#38BDF8", backgroundColor: "#081424" }
                    : undefined,
                ]}
                className="rounded-xl border border-[#1E293B] bg-[#04070E] p-3"
              >
                <View className="flex-row items-center justify-between">
                  <Text className="text-[11px] font-semibold uppercase text-[#9CA3AF]">
                    1D-CNN Acc
                  </Text>
                  <Layers size={14} color="#38BDF8" />
                </View>
                <Text className="mt-1.5 text-xl font-bold text-[#F9FAFB]">
                  {formatPercent(metrics.cnn_accuracy)}
                </Text>
                <Text className="mt-0.5 text-[11px] text-[#9CA3AF]">
                  PyTorch deep classifier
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
                style={[
                  cardWidthStyle,
                  selectedModel === "isoforest"
                    ? { borderColor: "#F59E0B", backgroundColor: "#1B1306" }
                    : undefined,
                ]}
                className="rounded-xl border border-[#1E293B] bg-[#04070E] p-3"
              >
                <View className="flex-row items-center justify-between">
                  <Text className="text-[11px] font-semibold uppercase text-[#9CA3AF]">
                    Isolation Forest
                  </Text>
                  <BrainCircuit size={14} color="#F59E0B" />
                </View>
                <Text className="mt-1.5 text-xl font-bold text-[#FCD34D]">
                  {formatPercent(metrics.isolation_forest_contamination)}
                </Text>
                <Text className="mt-0.5 text-[11px] text-[#9CA3AF]">
                  Zero-day anomaly rate
                </Text>
              </Pressable>
            </View>

            {selectedModel ? (
              <View className="mt-1 rounded-xl border border-[#1E293B] bg-[#04070E] px-3.5 py-2.5">
                {selectedModel === "rf_binary" ? (
                  <Text className="font-mono text-xs text-[#67E8F9]">
                    RF Binary · Val: {formatPercent(metrics.binary_accuracy)} · Holdout:{" "}
                    {metrics.holdout_binary_accuracy !== undefined
                      ? formatPercent(metrics.holdout_binary_accuracy)
                      : "N/A"}{" "}
                    · Fusion weight: 0.40
                  </Text>
                ) : selectedModel === "rf_multi" ? (
                  <Text className="font-mono text-xs text-[#6EE7B7]">
                    RF Multiclass · Val: {formatPercent(metrics.multiclass_accuracy)} (F1{" "}
                    {formatPercent(metrics.multiclass_f1)}) · Holdout:{" "}
                    {metrics.holdout_multiclass_accuracy !== undefined
                      ? formatPercent(metrics.holdout_multiclass_accuracy)
                      : "N/A"}{" "}
                    · Classes: Normal, DoS, Probe, R2L, U2R
                  </Text>
                ) : selectedModel === "cnn" ? (
                  <Text className="font-mono text-xs text-[#38BDF8]">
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
                  <Text className="font-mono text-xs text-[#FCD34D]">
                    Isolation Forest · Contamination:{" "}
                    {formatPercent(metrics.isolation_forest_contamination)} · Outlier AUC:{" "}
                    {metrics.isolation_forest_auc !== undefined
                      ? formatPercent(metrics.isolation_forest_auc)
                      : "N/A"}{" "}
                    · Zero-day trigger: CNN &gt;= 0.65 &amp; Anom &gt;= 0.55
                  </Text>
                )}
              </View>
            ) : null}

            <View className="mt-1 flex-row flex-wrap gap-3 border-t border-[#1E293B] pt-2.5">
              <Text className="text-xs text-[#9CA3AF]">
                Features:{" "}
                <Text className="font-semibold text-[#D1D5DB]">
                  {metrics.feature_count}
                </Text>
              </Text>
              <Text className="text-xs text-[#9CA3AF]">
                Train Samples:{" "}
                <Text className="font-semibold text-[#D1D5DB]">
                  {formatCompactNumber(metrics.train_samples)}
                </Text>
              </Text>
              <Text className="text-xs text-[#9CA3AF]">
                Test Samples:{" "}
                <Text className="font-semibold text-[#D1D5DB]">
                  {formatCompactNumber(metrics.test_samples)}
                </Text>
              </Text>
              {metrics.dataset_source ? (
                <Text className="text-xs text-[#9CA3AF]">
                  Dataset:{" "}
                  <Text className="font-semibold text-[#67E8F9]">
                    {metrics.dataset_source}
                  </Text>
                </Text>
              ) : null}
            </View>
          </>
        )}
      </View>

      {/* Search, Severity, Protocol & Sort Bar */}
      <View
        style={{
          backgroundColor: "rgba(8, 12, 22, 0.88)",
          borderTopColor: "rgba(255, 255, 255, 0.08)",
        }}
        className="gap-2.5 rounded-2xl border border-[#1E293B] p-3.5"
      >
        <View className="min-h-[42px] flex-row items-center gap-2 rounded-lg border border-[#1E293B] bg-[#04070E] px-3">
          <Search size={16} color="#9CA3AF" />
          <TextInput
            value={searchQuery}
            onChangeText={handleSearchChange}
            maxLength={128}
            placeholder="Search by IP, port, service, rule, or attack family..."
            placeholderTextColor="#9CA3AF"
            accessibilityLabel="Search historical alerts"
            className="flex-1 py-2 text-xs text-[#F9FAFB]"
          />
          {searchQuery.length > 0 ? (
            <Pressable
              onPress={() => setSearchQuery("")}
              accessibilityRole="button"
              accessibilityLabel="Clear search query"
              className="min-h-[36px] min-w-[36px] items-center justify-center"
            >
              <X size={15} color="#9CA3AF" />
            </Pressable>
          ) : null}
        </View>

        <View className="flex-row flex-wrap items-center justify-between gap-2">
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
                  className="min-h-[36px] flex-row items-center gap-1.5 rounded-lg border px-3 py-1.5"
                  style={{
                    backgroundColor: isSelected
                      ? visual?.bg ?? "rgba(6, 182, 212, 0.18)"
                      : "#04070E",
                    borderColor: isSelected
                      ? visual?.border ?? "rgba(6, 182, 212, 0.55)"
                      : "#1E293B",
                  }}
                >
                  {Icon ? (
                    <Icon
                      size={13}
                      color={isSelected ? visual?.text : "#9CA3AF"}
                    />
                  ) : null}
                  <Text
                    className="text-xs font-bold"
                    style={{
                      color: isSelected
                        ? visual?.text ?? "#67E8F9"
                        : "#D1D5DB",
                    }}
                  >
                    {option}
                  </Text>
                </Pressable>
              );
            })}
          </View>

          <Text className="text-xs text-[#9CA3AF]">
            {filteredAlerts.length} matching records
          </Text>
        </View>

        {/* Interactive Protocol Filter + Sort Order Row */}
        <View className="flex-row flex-wrap items-center justify-between gap-2 border-t border-[#1E293B] pt-2.5">
          <View className="flex-row flex-wrap items-center gap-1.5">
            <Text className="mr-1 text-[10px] font-bold uppercase tracking-wider text-[#64748B]">
              Proto
            </Text>
            {PROTOCOL_OPTIONS.map((proto) => {
              const selected = protocolFilter === proto;
              return (
                <Pressable
                  key={proto}
                  onPress={() => setProtocolFilter(proto)}
                  accessibilityRole="button"
                  accessibilityState={{ selected }}
                  className="rounded-md border px-2.5 py-1"
                  style={{
                    backgroundColor: selected
                      ? "rgba(6, 182, 212, 0.18)"
                      : "#04070E",
                    borderColor: selected ? "rgba(6, 182, 212, 0.55)" : "#1E293B",
                  }}
                >
                  <Text
                    className="font-mono text-[11px] font-bold"
                    style={{ color: selected ? "#67E8F9" : "#94A3B8" }}
                  >
                    {proto}
                  </Text>
                </Pressable>
              );
            })}
          </View>

          <View className="flex-row flex-wrap items-center gap-1.5">
            <Text className="mr-1 text-[10px] font-bold uppercase tracking-wider text-[#64748B]">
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
                  className="rounded-md border px-2.5 py-1"
                  style={{
                    backgroundColor: selected
                      ? "rgba(16, 185, 129, 0.16)"
                      : "#04070E",
                    borderColor: selected ? "rgba(16, 185, 129, 0.55)" : "#1E293B",
                  }}
                >
                  <Text
                    className="text-[11px] font-bold"
                    style={{ color: selected ? "#6EE7B7" : "#94A3B8" }}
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
      />
    </SafeAreaView>
  );
}
