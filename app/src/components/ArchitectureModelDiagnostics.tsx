import React, { useMemo, useState } from "react";
import { Pressable, Text, View, useWindowDimensions } from "react-native";
import { useQuery } from "@tanstack/react-query";
import { LinearGradient } from "expo-linear-gradient";
import Svg, { Line, Path, Circle, Text as SvgText } from "react-native-svg";
import { BarChart3, ChevronDown, ChevronUp, Database, Grid } from "lucide-react-native";
import { fetchDatasetCatalog, fetchTrainingHistory } from "@/lib/api";
import { formatCompactNumber, formatPercent } from "@/lib/format";
import { SOC_COLORS, SURFACE_NESTED_STYLE } from "@/lib/theme";
import type { ModelMetrics, TrainingHistoryEntry } from "@/types/nids";

interface ArchitectureModelDiagnosticsProps {
  metrics?: ModelMetrics;
  isFocused: boolean;
}

function buildPolylinePath(
  points: { x: number; y: number }[]
): string {
  if (points.length === 0) return "";
  return points
    .map((pt, idx) => `${idx === 0 ? "M" : "L"} ${pt.x.toFixed(1)} ${pt.y.toFixed(1)}`)
    .join(" ");
}

function TrainingCurvesChart({ entries }: { entries: TrainingHistoryEntry[] }) {
  const ordered = useMemo(() => {
    const copy = [...entries];
    copy.sort((a, b) => (a.round !== b.round ? a.round - b.round : a.epoch - b.epoch));
    return copy;
  }, [entries]);

  if (ordered.length === 0) {
    return (
      <View
        style={SURFACE_NESTED_STYLE}
        className="mt-3 rounded-xl border p-3.5"
      >
        <Text className="text-xs text-[#94A3B8]">
          No training history recorded yet. Trigger a model retrain to populate epoch curves.
        </Text>
      </View>
    );
  }

  const W = 540;
  const H = 170;
  const padL = 36;
  const padR = 14;
  const padT = 16;
  const padB = 24;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const maxLoss = Math.max(1.0, ...ordered.map((e) => e.train_loss));

  const mapPoint = (idx: number, val01: number) => {
    const x =
      ordered.length === 1
        ? padL + plotW / 2
        : padL + (idx / (ordered.length - 1)) * plotW;
    const clamped = Math.min(1, Math.max(0, val01));
    const y = padT + (1 - clamped) * plotH;
    return { x, y };
  };

  const accPts = ordered.map((e, i) => mapPoint(i, e.val_acc));
  const f1Pts = ordered.map((e, i) => mapPoint(i, e.val_f1));
  const lossPts = ordered.map((e, i) => mapPoint(i, Math.min(1, e.train_loss / maxLoss)));

  const latest = ordered[ordered.length - 1];
  const bestF1 = Math.max(...ordered.map((e) => e.val_f1));

  return (
    <View style={SURFACE_NESTED_STYLE} className="mt-3 rounded-xl border p-3.5">
      <View className="flex-row flex-wrap items-center justify-between gap-2">
        <Text className="text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
          1D-CNN Validation &amp; Loss Progression ({ordered.length} epochs)
        </Text>
        <View className="flex-row items-center gap-3">
          <Text className="font-mono text-[11px] font-bold text-[#6EE7B7]">
            Best F1: {formatPercent(bestF1)}
          </Text>
          <Text className="font-mono text-[11px] font-bold text-[#67E8F9]">
            Val Acc: {formatPercent(latest.val_acc)}
          </Text>
          <Text className="font-mono text-[11px] font-bold text-[#FCA5A5]">
            Loss: {latest.train_loss.toFixed(4)}
          </Text>
        </View>
      </View>

      <View className="mt-2 overflow-hidden rounded-lg bg-[#040812] p-1">
        <Svg viewBox={`0 0 ${W} ${H}`} width="100%" height={155}>
          {[0, 0.5, 1].map((tick) => {
            const y = padT + (1 - tick) * plotH;
            return (
              <React.Fragment key={tick}>
                <Line
                  x1={padL}
                  y1={y}
                  x2={W - padR}
                  y2={y}
                  stroke="#1E293B"
                  strokeWidth={1}
                  strokeDasharray="3 4"
                />
                <SvgText
                  x={4}
                  y={y + 3}
                  fill="#94A3B8"
                  fontSize={9}
                >
                  {Math.round(tick * 100)}%
                </SvgText>
              </React.Fragment>
            );
          })}

          <Path d={buildPolylinePath(accPts)} stroke="#67E8F9" strokeWidth={2} fill="none" />
          <Path d={buildPolylinePath(f1Pts)} stroke="#6EE7B7" strokeWidth={2} fill="none" />
          <Path
            d={buildPolylinePath(lossPts)}
            stroke="#FCA5A5"
            strokeWidth={1.75}
            strokeDasharray="4 3"
            fill="none"
          />

          {accPts.length > 0 ? (
            <>
              <Circle
                cx={accPts[accPts.length - 1].x}
                cy={accPts[accPts.length - 1].y}
                r={3.5}
                fill="#67E8F9"
              />
              <Circle
                cx={f1Pts[f1Pts.length - 1].x}
                cy={f1Pts[f1Pts.length - 1].y}
                r={3.5}
                fill="#6EE7B7"
              />
            </>
          ) : null}

          <SvgText x={padL} y={H - 5} fill="#94A3B8" fontSize={9}>
            Ep {ordered[0].epoch}
          </SvgText>
          <SvgText x={W - padR - 36} y={H - 5} fill="#94A3B8" fontSize={9}>
            Ep {latest.epoch}
          </SvgText>
        </Svg>
      </View>

      <View className="mt-2 flex-row flex-wrap items-center gap-4">
        <Text className="font-mono text-[11px] text-[#67E8F9]">— Val Accuracy</Text>
        <Text className="font-mono text-[11px] text-[#6EE7B7]">— Val Macro-F1</Text>
        <Text className="font-mono text-[11px] text-[#FCA5A5]">
          -- Scaled Train Loss (max {maxLoss.toFixed(2)})
        </Text>
      </View>
    </View>
  );
}

export default function ArchitectureModelDiagnostics({
  metrics,
  isFocused,
}: ArchitectureModelDiagnosticsProps) {
  const { width } = useWindowDimensions();
  const isWide = width >= 920;
  const [showCatalog, setShowCatalog] = useState(false);

  const historyQuery = useQuery({
    queryKey: ["training-history"],
    queryFn: () => fetchTrainingHistory(40),
    staleTime: 30000,
    enabled: isFocused,
  });

  const catalogQuery = useQuery({
    queryKey: ["dataset-catalog"],
    queryFn: fetchDatasetCatalog,
    staleTime: 60000,
    enabled: isFocused,
  });

  const cm = metrics?.confusion_matrix;
  const historyItems = historyQuery.data?.items ?? [];
  const catalogItems = catalogQuery.data?.items ?? [];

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
          <BarChart3 size={18} color="#67E8F9" />
          <Text className="text-[15px] font-bold text-[#F8FAFC]">
            Model Confusion Matrix &amp; Training Diagnostics
          </Text>
        </View>
        {metrics ? (
          <View className="flex-row flex-wrap items-center gap-2">
            <Text className="font-mono text-xs font-bold text-[#6EE7B7]">
              Precision:{" "}
              {metrics.precision !== undefined ? formatPercent(metrics.precision) : "N/A"}
            </Text>
            <Text className="font-mono text-xs font-bold text-[#67E8F9]">
              Recall:{" "}
              {metrics.recall !== undefined ? formatPercent(metrics.recall) : "N/A"}
            </Text>
            <Text className="font-mono text-xs font-bold text-[#FCD34D]">
              Val FPR:{" "}
              {metrics.false_positive_rate !== undefined
                ? formatPercent(metrics.false_positive_rate)
                : "N/A"}
            </Text>
            {metrics.holdout_false_positive_rate !== undefined ? (
              <Text className="font-mono text-xs font-bold text-[#FCA5A5]">
                Holdout FPR: {formatPercent(metrics.holdout_false_positive_rate)}
              </Text>
            ) : null}
          </View>
        ) : null}
      </View>

      <View className={isWide ? "mt-2 flex-row gap-3.5" : "mt-2 gap-3.5"}>
        {/* 5x5 Confusion Matrix */}
        <View
          style={{
            flex: isWide ? 1 : undefined,
            ...SURFACE_NESTED_STYLE,
          }}
          className="mt-3 rounded-xl border p-3.5"
        >
          <View className="flex-row items-center gap-2">
            <Grid size={14} color="#6EE7B7" />
            <Text className="text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
              Validation Confusion Matrix (Rows = Actual, Cols = Pred)
            </Text>
          </View>

          {cm && cm.labels.length > 0 && cm.matrix.length > 0 ? (
            <View className="mt-3 gap-1.5">
              {/* Column Headers */}
              <View className="flex-row items-center gap-1">
                <View className="w-16" />
                {cm.labels.map((lbl) => (
                  <View key={lbl} className="flex-1 items-center">
                    <Text className="font-mono text-[10px] font-bold text-[#94A3B8]">
                      {lbl}
                    </Text>
                  </View>
                ))}
              </View>

              {cm.matrix.map((row, rIdx) => {
                const rowSum = Math.max(
                  1,
                  row.reduce((acc, v) => acc + v, 0)
                );
                return (
                  <View key={cm.labels[rIdx] ?? rIdx} className="flex-row items-center gap-1">
                    <View className="w-16">
                      <Text className="font-mono text-[11px] font-bold text-[#CBD5E1]">
                        {cm.labels[rIdx] ?? rIdx}
                      </Text>
                    </View>
                    {row.map((val, cIdx) => {
                      const ratio = val / rowSum;
                      const isDiag = rIdx === cIdx;
                      const bg = isDiag
                        ? `rgba(16, 185, 129, ${(0.14 + ratio * 0.45).toFixed(2)})`
                        : val > 0
                          ? `rgba(239, 68, 68, ${(0.12 + ratio * 0.45).toFixed(2)})`
                          : "rgba(15, 23, 42, 0.7)";
                      return (
                        <View
                          key={`${rIdx}-${cIdx}`}
                          className="flex-1 items-center justify-center rounded-md border border-[#1E293B] py-1.5"
                          style={{ backgroundColor: bg }}
                        >
                          <Text
                            className="font-mono text-[11px] font-bold"
                            style={{
                              color: isDiag
                                ? "#6EE7B7"
                                : val > 0
                                  ? "#FCA5A5"
                                  : "#64748B",
                            }}
                          >
                            {formatCompactNumber(val)}
                          </Text>
                        </View>
                      );
                    })}
                  </View>
                );
              })}
            </View>
          ) : (
            <Text className="mt-3 text-xs text-[#94A3B8]">
              Confusion matrix not found in current model metrics.
            </Text>
          )}
        </View>

        {/* Training History Curves */}
        <View style={{ flex: isWide ? 1.15 : undefined }}>
          <TrainingCurvesChart entries={historyItems} />
        </View>
      </View>

      {/* Collapsible Dataset Catalog */}
      <View className="mt-3.5">
        <Pressable
          onPress={() => setShowCatalog((prev) => !prev)}
          accessibilityRole="button"
          accessibilityState={{ expanded: showCatalog }}
          style={SURFACE_NESTED_STYLE}
          className="flex-row items-center justify-between rounded-xl border px-3.5 py-2.5"
        >
          <View className="flex-row items-center gap-2">
            <Database size={15} color="#D8B4FE" />
            <Text className="text-xs font-bold uppercase tracking-wider text-[#F8FAFC]">
              Supported NIDS Dataset Catalog ({catalogQuery.data?.total ?? catalogItems.length})
            </Text>
          </View>
          <View className="flex-row items-center gap-1.5">
            <Text className="text-xs font-semibold text-[#CBD5E1]">
              {showCatalog ? "Hide Catalog" : "Browse Catalog"}
            </Text>
            {showCatalog ? (
              <ChevronUp size={15} color="#CBD5E1" />
            ) : (
              <ChevronDown size={15} color="#CBD5E1" />
            )}
          </View>
        </Pressable>

        {showCatalog ? (
          <View className="mt-2.5 flex-row flex-wrap gap-2">
            {catalogItems.map((ds) => {
              const badgeColor =
                ds.status === "trained"
                  ? "#6EE7B7"
                  : ds.status === "ready_to_train"
                    ? "#67E8F9"
                    : "#94A3B8";
              return (
                <View
                  key={ds.name}
                  style={{
                    ...SURFACE_NESTED_STYLE,
                    width: isWide ? "49%" : "100%",
                  }}
                  className="rounded-xl border p-3"
                >
                  <View className="flex-row items-center justify-between gap-2">
                    <Text className="text-[13px] font-bold text-[#F8FAFC]">
                      {ds.name}
                    </Text>
                    <Text
                      className="font-mono text-[10px] font-bold uppercase"
                      style={{ color: badgeColor }}
                    >
                      {ds.category} · {ds.status.replace(/_/g, " ")}
                    </Text>
                  </View>
                  <Text className="mt-1 text-xs text-[#CBD5E1]" numberOfLines={2}>
                    {ds.description}
                  </Text>
                  <Text className="mt-1 font-mono text-[11px] text-[#FCD34D]">
                    Covers: {ds.attacks}
                  </Text>
                </View>
              );
            })}
          </View>
        ) : null}
      </View>
    </LinearGradient>
  );
}
