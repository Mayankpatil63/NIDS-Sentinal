import React, { Component, useMemo, useState } from "react";
import { LayoutChangeEvent, Text, View } from "react-native";
import { LineChart } from "react-native-gifted-charts";
import { Activity } from "lucide-react-native";
import { formatBytesPerSec } from "@/lib/format";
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

  const handleLayout = (event: LayoutChangeEvent) => {
    const nextWidth = Math.round(event.nativeEvent.layout.width);
    if (nextWidth > 0 && Math.abs(nextWidth - containerWidth) > 4) {
      setContainerWidth(nextWidth);
    }
  };

  const chartData = useMemo(() => {
    if (data.length === 0) return [];
    const points =
      data.length === 1
        ? [{ label: "", value: 0, threats: 0 }, ...data]
        : data;

    return points.map((pt, idx) => {
      const showLabel =
        idx === 0 ||
        idx === points.length - 1 ||
        idx % Math.max(1, Math.floor(points.length / 4)) === 0;
      return {
        value: pt.value,
        label: showLabel ? pt.label : "",
        dataPointColor: pt.threats > 0 ? "#EF4444" : "#06B6D4",
      };
    });
  }, [data]);

  const peakPps = useMemo(() => {
    if (chartData.length === 0) return 20;
    const maxVal = Math.max(...chartData.map((d) => d.value));
    return Math.max(20, Math.ceil(maxVal * 1.25));
  }, [chartData]);

  const innerChartWidth = Math.max(220, containerWidth - 84);
  const pointCount = Math.max(chartData.length, 2);
  const computedSpacing = Math.max(
    8,
    Math.floor((innerChartWidth - 32) / Math.max(1, pointCount - 1))
  );

  const fallbackBars = (
    <View className="h-[180px] flex-row items-end gap-1 rounded-lg border border-[#1F2937] bg-[#090D16]/60 p-3">
      {data.map((pt, idx) => {
        const pct = Math.max(8, Math.min(100, Math.round((pt.value / peakPps) * 100)));
        return (
          <View
            key={`${pt.label}-${idx}`}
            className="flex-1 rounded-t"
            style={{
              height: `${pct}%`,
              backgroundColor: pt.threats > 0 ? "#EF4444" : "#06B6D4",
            }}
          />
        );
      })}
    </View>
  );

  return (
    <View
      onLayout={handleLayout}
      style={{ backgroundColor: "rgba(13, 20, 36, 0.84)" }}
      className="rounded-2xl border border-[#1E293B] p-4"
    >
      <View className="mb-3 flex-row flex-wrap items-center justify-between gap-2">
        <View className="flex-row items-center gap-2">
          <View className="h-8 w-8 items-center justify-center rounded-lg bg-[#06B6D4]/15">
            <Activity size={17} color="#06B6D4" />
          </View>
          <View>
            <Text className="text-sm font-bold text-[#F9FAFB]">
              Live Traffic Throughput
            </Text>
            <Text className="text-xs text-[#9CA3AF]">
              Packets/sec rolling window ({data.length}/30 intervals)
            </Text>
          </View>
        </View>

        <View className="flex-row items-center gap-4">
          <View className="items-end">
            <Text className="text-xs text-[#9CA3AF]">Rate</Text>
            <Text className="text-sm font-bold text-[#67E8F9]">
              {Math.round(stats?.packets_per_sec ?? 0)} pkt/s
            </Text>
          </View>
          <View className="items-end">
            <Text className="text-xs text-[#9CA3AF]">Bandwidth</Text>
            <Text className="text-sm font-bold text-[#D1D5DB]">
              {formatBytesPerSec(stats?.bytes_per_sec ?? 0)}
            </Text>
          </View>
        </View>
      </View>

      {chartData.length === 0 ? (
        <View className="h-[180px] items-center justify-center rounded-lg border border-dashed border-[#1F2937] bg-[#090D16]/60 px-4">
          <Activity size={24} color="#06B6D4" />
          <Text className="mt-2 text-sm font-semibold text-[#D1D5DB]">
            Awaiting Packet Telemetry
          </Text>
          <Text className="mt-1 text-center text-xs text-[#9CA3AF]">
            Connect to the FastAPI stream with Live Capture active to plot
            real-time packet throughput.
          </Text>
        </View>
      ) : (
        <View className="overflow-hidden pt-2 pb-10">
          <ChartErrorBoundary fallback={fallbackBars}>
            <LineChart
              data={chartData}
              width={innerChartWidth}
              height={170}
              maxValue={peakPps}
              noOfSections={4}
              areaChart
              curved
              isAnimated={false}
              spacing={computedSpacing}
              initialSpacing={12}
              endSpacing={12}
              color="#06B6D4"
              thickness={2.5}
              startFillColor="rgba(6, 182, 212, 0.30)"
              endFillColor="rgba(6, 182, 212, 0.02)"
              startOpacity={0.9}
              endOpacity={0.1}
              hideDataPoints={chartData.length > 18}
              dataPointsRadius={3}
              dataPointsColor="#06B6D4"
              rulesType="dashed"
              rulesColor="#1F2937"
              dashWidth={4}
              dashGap={4}
              xAxisColor="#1F2937"
              yAxisColor="#1F2937"
              yAxisThickness={1}
              xAxisThickness={1}
              yAxisLabelWidth={42}
              xAxisLabelsHeight={26}
              xAxisLabelsVerticalShift={4}
              yAxisTextStyle={{ color: "#9CA3AF", fontSize: 11 }}
              xAxisLabelTextStyle={{
                color: "#9CA3AF",
                fontSize: 10,
                width: 44,
                textAlign: "center",
              }}
              disableScroll
            />
          </ChartErrorBoundary>
        </View>
      )}
    </View>
  );
}
