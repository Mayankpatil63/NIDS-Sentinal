import React, { Component, useMemo, useState } from "react";
import { LayoutChangeEvent, Pressable, Text, View } from "react-native";
import { LineChart } from "react-native-gifted-charts";
import { Activity, ChevronLeft, ChevronRight } from "lucide-react-native";
import { formatBytesPerSec } from "@/lib/format";
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import type { ThroughputPoint, TrafficStat } from "@/types/nids";

interface ThroughputChartProps {
  data: ThroughputPoint[];
  stats: TrafficStat | null;
}

class ChartErrorBoundary extends Component<
  { children: React.ReactNode; fallback: React.ReactNode },
  { hasError: boolean }
> {
  state = { hasError: false };
  static getDerivedStateFromError() {
    return { hasError: true };
  }
  render() {
    if (this.state.hasError) {
      return this.props.fallback;
    }
    return this.props.children;
  }
}

export function ThroughputChart({ data, stats }: ThroughputChartProps) {
  const [containerWidth, setContainerWidth] = useState<number>(360);
  const [metricMode, setMetricMode] = useState<"packets" | "threats">("packets");
  const [windowSpan, setWindowSpan] = useState<10 | 20 | 30>(30);
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null);

  const handleLayout = (event: LayoutChangeEvent) => {
    const nextWidth = Math.round(event.nativeEvent.layout.width);
    if (nextWidth > 0 && Math.abs(nextWidth - containerWidth) > 4) {
      setContainerWidth(nextWidth);
    }
  };

  const visibleData = useMemo(() => data.slice(-windowSpan), [data, windowSpan]);

  const chartData = useMemo(() => {
    if (visibleData.length === 0) return [];
    const points =
      visibleData.length === 1
        ? [{ label: "", value: 0, threats: 0 }, ...visibleData]
        : visibleData;

    return points.map((pt, idx) => {
      const showLabel =
        idx === 0 ||
        idx === points.length - 1 ||
        idx % Math.max(1, Math.floor(points.length / 4)) === 0;
      const metricValue = metricMode === "threats" ? pt.threats : pt.value;
      return {
        value: metricValue,
        label: showLabel ? pt.label : "",
        dataPointColor:
          metricMode === "threats" || pt.threats > 0 ? "#EF4444" : "#22D3EE",
      };
    });
  }, [metricMode, visibleData]);

  const peakVal = useMemo(() => {
    if (chartData.length === 0) return 20;
    const maxVal = Math.max(...chartData.map((d) => d.value));
    return Math.max(metricMode === "threats" ? 5 : 20, Math.ceil(maxVal * 1.25));
  }, [chartData, metricMode]);

  const activePointIndex = useMemo(() => {
    if (visibleData.length === 0) return null;
    if (selectedIndex === null) return visibleData.length - 1;
    return Math.min(Math.max(0, selectedIndex), visibleData.length - 1);
  }, [selectedIndex, visibleData.length]);

  const inspectedPoint =
    activePointIndex !== null ? visibleData[activePointIndex] : null;

  const innerChartWidth = Math.max(220, containerWidth - 84);
  const pointCount = Math.max(chartData.length, 2);
  const computedSpacing = Math.max(
    8,
    Math.floor((innerChartWidth - 32) / Math.max(1, pointCount - 1))
  );

  const lineColor = metricMode === "threats" ? "#EF4444" : "#22D3EE";
  const startFill =
    metricMode === "threats"
      ? "rgba(239, 68, 68, 0.34)"
      : "rgba(34, 211, 238, 0.34)";
  const endFill =
    metricMode === "threats"
      ? "rgba(239, 68, 68, 0.03)"
      : "rgba(34, 211, 238, 0.03)";

  const fallbackBars = (
    <View
      style={SURFACE_NESTED_STYLE}
      className="h-[180px] flex-row items-end gap-1 rounded-xl border p-3"
    >
      {visibleData.map((pt, idx) => {
        const val = metricMode === "threats" ? pt.threats : pt.value;
        const pct = Math.max(8, Math.min(100, Math.round((val / peakVal) * 100)));
        const isPicked = activePointIndex === idx;
        return (
          <Pressable
            key={`${pt.label}-${idx}`}
            onPress={() => setSelectedIndex(idx)}
            accessibilityRole="button"
            accessibilityLabel={`Inspect telemetry interval ${pt.label || idx + 1}`}
            className="flex-1 rounded-t"
            style={{
              height: `${pct}%`,
              backgroundColor:
                pt.threats > 0 || metricMode === "threats" ? "#EF4444" : "#22D3EE",
              opacity: isPicked ? 1 : 0.78,
              borderTopWidth: isPicked ? 2 : 0,
              borderTopColor: "#F8FAFC",
            }}
          />
        );
      })}
    </View>
  );

  return (
    <View
      onLayout={handleLayout}
      style={SURFACE_CARD_STYLE}
      className="soc-glass h-full justify-between rounded-2xl border p-4"
    >
      <View className="mb-3 flex-row flex-wrap items-center justify-between gap-3">
        <View className="flex-row items-center gap-2.5">
          <View className="h-9 w-9 items-center justify-center rounded-lg border border-[#06B6D4]/45 bg-[#06B6D4]/20">
            <Activity size={18} color="#67E8F9" />
          </View>
          <View>
            <Text className="text-[15px] font-bold text-[#F8FAFC]">
              Live Traffic Throughput
            </Text>
            <Text className="text-xs font-medium text-[#CBD5E1]">
              {metricMode === "threats" ? "Threat detections" : "Packets/sec"} ·{" "}
              {visibleData.length}/{windowSpan} intervals
            </Text>
          </View>
        </View>

        <View className="flex-row flex-wrap items-center gap-3">
          {/* Interactive Metric & Window Toggles */}
          <View
            style={SURFACE_NESTED_STYLE}
            className="flex-row items-center gap-1 rounded-xl border p-1"
          >
            {(["packets", "threats"] as const).map((mode) => {
              const selected = metricMode === mode;
              return (
                <Pressable
                  key={mode}
                  onPress={() => setMetricMode(mode)}
                  accessibilityRole="button"
                  accessibilityState={{ selected }}
                  className="min-h-[32px] justify-center rounded-lg px-3 py-1"
                  style={{
                    backgroundColor: selected
                      ? mode === "threats"
                        ? "rgba(239, 68, 68, 0.24)"
                        : "rgba(6, 182, 212, 0.24)"
                      : "transparent",
                  }}
                >
                  <Text
                    className="text-xs font-bold"
                    style={{
                      color: selected
                        ? mode === "threats"
                          ? "#FCA5A5"
                          : "#67E8F9"
                        : "#CBD5E1",
                    }}
                  >
                    {mode === "packets" ? "Pkt/s" : "Threats"}
                  </Text>
                </Pressable>
              );
            })}
          </View>

          <View
            style={SURFACE_NESTED_STYLE}
            className="flex-row items-center gap-1 rounded-xl border p-1"
          >
            {([10, 20, 30] as const).map((span) => {
              const selected = windowSpan === span;
              return (
                <Pressable
                  key={span}
                  onPress={() => {
                    setWindowSpan(span);
                    setSelectedIndex(null);
                  }}
                  accessibilityRole="button"
                  accessibilityState={{ selected }}
                  className="min-h-[32px] justify-center rounded-lg px-2.5 py-1"
                  style={{
                    backgroundColor: selected ? "rgba(56, 189, 248, 0.24)" : "transparent",
                  }}
                >
                  <Text
                    className="font-mono text-xs font-bold"
                    style={{ color: selected ? "#67E8F9" : "#CBD5E1" }}
                  >
                    {span}t
                  </Text>
                </Pressable>
              );
            })}
          </View>

          <View className="flex-row items-center gap-4">
            <View className="items-end">
              <Text className="text-xs font-semibold uppercase text-[#CBD5E1]">Rate</Text>
              <Text
                style={{ fontVariant: ["tabular-nums"] }}
                className="text-[15px] font-bold text-[#67E8F9]"
              >
                {Math.round(stats?.packets_per_sec ?? 0)} pkt/s
              </Text>
            </View>
            <View className="items-end">
              <Text className="text-xs font-semibold uppercase text-[#CBD5E1]">Bandwidth</Text>
              <Text
                style={{ fontVariant: ["tabular-nums"] }}
                className="text-[15px] font-bold text-[#F8FAFC]"
              >
                {formatBytesPerSec(stats?.bytes_per_sec ?? 0)}
              </Text>
            </View>
          </View>
        </View>
      </View>

      {chartData.length === 0 ? (
        <View
          style={SURFACE_NESTED_STYLE}
          className="h-[180px] items-center justify-center rounded-xl border border-dashed px-4"
        >
          <Activity size={26} color="#67E8F9" />
          <Text className="mt-2.5 text-sm font-bold text-[#F8FAFC]">
            Awaiting Packet Telemetry
          </Text>
          <Text className="mt-1 text-center text-[13px] text-[#CBD5E1]">
            Connect to the FastAPI stream with Live Capture active to plot
            real-time packet throughput.
          </Text>
        </View>
      ) : (
        <View className="gap-2.5">
          <View className="overflow-hidden pt-2 pb-6">
            <ChartErrorBoundary fallback={fallbackBars}>
              <LineChart
                data={chartData}
                width={innerChartWidth}
                height={176}
                maxValue={peakVal}
                noOfSections={4}
                areaChart
                curved
                isAnimated={false}
                spacing={computedSpacing}
                initialSpacing={12}
                endSpacing={12}
                color={lineColor}
                thickness={2.75}
                startFillColor={startFill}
                endFillColor={endFill}
                startOpacity={0.95}
                endOpacity={0.12}
                hideDataPoints={chartData.length > 18}
                dataPointsRadius={4}
                dataPointsColor={lineColor}
                rulesType="dashed"
                rulesColor="#334155"
                dashWidth={4}
                dashGap={4}
                xAxisColor="#475569"
                yAxisColor="#475569"
                yAxisThickness={1}
                xAxisThickness={1}
                yAxisLabelWidth={44}
                xAxisLabelsHeight={26}
                xAxisLabelsVerticalShift={4}
                yAxisTextStyle={{ color: "#CBD5E1", fontSize: 12, fontWeight: "600" }}
                xAxisLabelTextStyle={{
                  color: "#CBD5E1",
                  fontSize: 11,
                  width: 48,
                  textAlign: "center",
                }}
                disableScroll
              />
            </ChartErrorBoundary>
          </View>

          {/* Interactive Interval Scrubber & Inspector Bar */}
          {inspectedPoint ? (
            <View
              style={SURFACE_NESTED_STYLE}
              className="flex-row flex-wrap items-center justify-between gap-2 rounded-xl border px-3.5 py-2.5"
            >
              <View className="flex-row flex-wrap items-center gap-3">
                <Text className="text-xs font-bold uppercase tracking-wider text-[#94A3B8]">
                  Interval
                </Text>
                <Text className="font-mono text-[13px] font-bold text-[#F8FAFC]">
                  {inspectedPoint.label || `Tick #${(activePointIndex ?? 0) + 1}`}
                </Text>
                <Text className="font-mono text-[13px] font-bold text-[#67E8F9]">
                  {inspectedPoint.value} pkt/s
                </Text>
                <Text
                  className="font-mono text-[13px] font-bold"
                  style={{
                    color: inspectedPoint.threats > 0 ? "#FCA5A5" : "#6EE7B7",
                  }}
                >
                  {inspectedPoint.threats} threats
                </Text>
              </View>

              <View className="flex-row items-center gap-2">
                <Pressable
                  onPress={() =>
                    setSelectedIndex((prev) => {
                      const base = prev ?? visibleData.length - 1;
                      return Math.max(0, base - 1);
                    })
                  }
                  disabled={(activePointIndex ?? 0) <= 0}
                  accessibilityRole="button"
                  accessibilityLabel="Previous telemetry interval"
                  style={{
                    borderColor: SOC_COLORS.borderStrong,
                    opacity: (activePointIndex ?? 0) <= 0 ? 0.4 : 1,
                  }}
                  className="min-h-[34px] min-w-[34px] items-center justify-center rounded-lg border bg-[#0D1322] p-1"
                >
                  <ChevronLeft size={16} color="#F8FAFC" />
                </Pressable>
                <Pressable
                  onPress={() =>
                    setSelectedIndex((prev) => {
                      const base = prev ?? visibleData.length - 1;
                      return Math.min(visibleData.length - 1, base + 1);
                    })
                  }
                  disabled={(activePointIndex ?? 0) >= visibleData.length - 1}
                  accessibilityRole="button"
                  accessibilityLabel="Next telemetry interval"
                  style={{
                    borderColor: SOC_COLORS.borderStrong,
                    opacity:
                      (activePointIndex ?? 0) >= visibleData.length - 1 ? 0.4 : 1,
                  }}
                  className="min-h-[34px] min-w-[34px] items-center justify-center rounded-lg border bg-[#0D1322] p-1"
                >
                  <ChevronRight size={16} color="#F8FAFC" />
                </Pressable>
                {selectedIndex !== null ? (
                  <Pressable
                    onPress={() => setSelectedIndex(null)}
                    accessibilityRole="button"
                    accessibilityLabel="Jump to latest live interval"
                    className="min-h-[34px] justify-center rounded-lg border border-[#22D3EE]/60 bg-[#06B6D4]/20 px-3 py-1"
                  >
                    <Text className="text-xs font-bold text-[#67E8F9]">
                      LIVE
                    </Text>
                  </Pressable>
                ) : null}
              </View>
            </View>
          ) : null}
        </View>
      )}
    </View>
  );
}
