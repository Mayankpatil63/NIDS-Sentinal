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
  BrainCircuit,
  ChartLine,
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

export default function AlertsHistoryScreen() {
  const isFocused = useIsFocused();
  const { width } = useWindowDimensions();
  const isWide = width >= 900;
  const cardWidthStyle = { width: (isWide ? "24.2%" : "48.8%") as `${number}%` };

  const [severityFilter, setSeverityFilter] = useState<"ALL" | Severity>("ALL");
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedAlert, setSelectedAlert] = useState<AlertItem | null>(null);

  const alertsQuery = useQuery({
    queryKey: ["historical-alerts", severityFilter],
    queryFn: () =>
      fetchRecentAlerts({
        limit: 200,
        severity: severityFilter,
      }),
    refetchInterval: 15000,
  });

  const metricsQuery = useQuery({
    queryKey: ["model-metrics"],
    queryFn: fetchModelMetrics,
    refetchInterval: 30000,
  });

  const filteredAlerts = useMemo(() => {
    const raw = alertsQuery.data ?? [];
    const q = searchQuery.trim().toLowerCase();
    if (!q) return raw;

    return raw.filter((item) => {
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
  }, [alertsQuery.data, searchQuery]);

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
      {/* Screen Header + Export & Refresh */}
      <View className="flex-row flex-wrap items-center justify-between gap-3 pt-1">
        <View
          className="flex-row items-center gap-3 rounded-2xl border border-[#1F2937] px-3.5 py-2.5"
          style={{ backgroundColor: "rgba(3, 6, 14, 0.94)" }}
        >
          <View
            className="h-10 w-10 items-center justify-center rounded-xl border border-[#06B6D4]/45"
            style={{ backgroundColor: "#040914" }}
          >
            <Database size={20} color="#06B6D4" />
          </View>
          <View>
            <Text className="text-lg font-extrabold tracking-wide text-[#F9FAFB]">
              Alert History & ML Benchmarks
            </Text>
            <Text className="text-xs text-[#9CA3AF]">
              Persisted SQLite audit log & NSL-KDD model evaluation
            </Text>
          </View>
        </View>

        <View className="flex-row items-center gap-2">
          <Pressable
            onPress={() => {
              void alertsQuery.refetch();
              void metricsQuery.refetch();
            }}
            accessibilityRole="button"
            accessibilityLabel="Refresh historical alerts and model metrics"
            className="min-h-[40px] flex-row items-center gap-1.5 rounded-lg border border-[#1F2937] bg-[#111827] px-3 py-2"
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

      {/* ML / DL Model Benchmark Cards */}
      <View
        style={{ backgroundColor: "rgba(13, 20, 36, 0.84)" }}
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
              Trained {formatDateTime(metrics.trained_at)}
            </Text>
          ) : null}
        </View>

        {metricsQuery.isLoading ? (
          <View className="flex-row items-center gap-2 py-4">
            <ActivityIndicator size="small" color="#06B6D4" />
            <Text className="text-xs text-[#9CA3AF]">
              Loading ML/DL evaluation metrics...
            </Text>
          </View>
        ) : metricsQuery.isError || !metrics ? (
          <View className="gap-1 rounded-lg border border-[#EF4444]/35 bg-[#090D16] p-3">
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
              <View
                style={cardWidthStyle}
                className="rounded-lg border border-[#1F2937] bg-[#090D16] p-3"
              >
                <View className="flex-row items-center justify-between">
                  <Text className="text-[11px] font-semibold uppercase text-[#9CA3AF]">
                    RF Binary Acc
                  </Text>
                  <Cpu size={14} color="#06B6D4" />
                </View>
                <Text className="mt-1.5 text-xl font-bold text-[#67E8F9]">
                  {formatPercent(metrics.binary_accuracy)}
                </Text>
                <Text className="mt-0.5 text-[11px] text-[#9CA3AF]">
                  Attack vs Normal
                </Text>
              </View>

              <View
                style={cardWidthStyle}
                className="rounded-lg border border-[#1F2937] bg-[#090D16] p-3"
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
              </View>

              <View
                style={cardWidthStyle}
                className="rounded-lg border border-[#1F2937] bg-[#090D16] p-3"
              >
                <View className="flex-row items-center justify-between">
                  <Text className="text-[11px] font-semibold uppercase text-[#9CA3AF]">
                    1D-CNN Acc
                  </Text>
                  <Layers size={14} color="#06B6D4" />
                </View>
                <Text className="mt-1.5 text-xl font-bold text-[#F9FAFB]">
                  {formatPercent(metrics.cnn_accuracy)}
                </Text>
                <Text className="mt-0.5 text-[11px] text-[#9CA3AF]">
                  PyTorch deep classifier
                </Text>
              </View>

              <View
                style={cardWidthStyle}
                className="rounded-lg border border-[#1F2937] bg-[#090D16] p-3"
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
              </View>
            </View>

            <View className="mt-1 flex-row flex-wrap gap-3 border-t border-[#1F2937] pt-2.5">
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
            </View>
          </>
        )}
      </View>

      {/* Search & Severity Filter Bar */}
      <View
        style={{ backgroundColor: "rgba(13, 20, 36, 0.84)" }}
        className="gap-2.5 rounded-2xl border border-[#1E293B] p-3.5"
      >
        <View className="min-h-[42px] flex-row items-center gap-2 rounded-lg border border-[#1F2937] bg-[#090D16] px-3">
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
                      : "#090D16",
                    borderColor: isSelected
                      ? visual?.border ?? "rgba(6, 182, 212, 0.55)"
                      : "#1F2937",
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
