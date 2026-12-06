import React, { useState } from "react";
import {
  ActivityIndicator,
  Image,
  Pressable,
  ScrollView,
  Text,
  View,
  useWindowDimensions,
} from "react-native";
import { useIsFocused } from "@react-navigation/native";
import { useQuery } from "@tanstack/react-query";
import { LinearGradient } from "expo-linear-gradient";
import Svg, {
  Circle,
  Defs,
  G,
  Line,
  Path,
  Rect,
  LinearGradient as SvgLinearGradient,
  Stop,
  Text as SvgText,
} from "react-native-svg";
import {
  ArrowDown,
  BrainCircuit,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Cpu,
  Database,
  GitBranch,
  Layers,
  Network,
  Radio,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Workflow,
} from "lucide-react-native";
import type { ComponentType } from "react";
import { SafeAreaView } from "react-native-safe-area-context";
import ArchitectureLiveVisualizer from "@/components/ArchitectureLiveVisualizer";
import ElectricLogo from "@/components/ElectricLogo";
import GlitchText from "@/components/GlitchText";
import { SystemStateCard } from "@/components/SystemStateCard";
import { fetchHealthStatus, fetchModelMetrics } from "@/lib/api";
import { formatCompactNumber, formatPercent } from "@/lib/format";
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";

const HERO_ART = require("../assets/images/nids_pipeline_hero.jpg");
const HYBRID_CORE_ART = require("../assets/images/nids_hybrid_core.jpg");

interface StageSpec {
  id: string;
  step: string;
  title: string;
  subtitle: string;
  modulePath: string;
  accent: string;
  tintBg: string;
  border: string;
  icon: ComponentType<{ size?: number; color?: string }>;
  summary: string;
  inputs: string[];
  outputs: string[];
  mechanics: string[];
}

const ARCH_LOGO_SVG = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(
  '<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128"><path d="M64 10L18 28v34c0 28.5 19.6 52.8 46 58 26.4-5.2 46-29.5 46-58V28L64 10z" fill="#fff"/></svg>'
)}`;

const PIPELINE_STAGES: StageSpec[] = [
  {
    id: "capture",
    step: "01",
    title: "Live Packet Ingestion",
    subtitle: "Scapy AsyncSniffer",
    modulePath: "backend/capture/sniffer.py",
    accent: "#06B6D4",
    tintBg: "rgba(6, 182, 212, 0.16)",
    border: "rgba(6, 182, 212, 0.48)",
    icon: Radio,
    summary:
      "Captures live IPv4 frames off the host network interface asynchronously without blocking FastAPI, normalizing TCP, UDP, and ICMP headers into structured PacketEvent records.",
    inputs: ["Raw IPv4 packets (filter='ip')", "TCP flags, ports, payload size"],
    outputs: ["Bounded Queue (max 2,000 events)", "Normalized PacketEvent stream"],
    mechanics: [
      "Background capture thread drained in up to 500-packet batches every 1.0s.",
      "Infers NSL-KDD service classes (http, ssh, ftp, dns, smtp, eco_i, private).",
      "Evicts oldest buffered event under burst overflow to protect host memory.",
    ],
  },
  {
    id: "features",
    step: "02",
    title: "Flow Feature Extractor",
    subtitle: "10s Sliding Window",
    modulePath: "backend/capture/flow_extractor.py",
    accent: "#38BDF8",
    tintBg: "rgba(56, 189, 248, 0.16)",
    border: "rgba(56, 189, 248, 0.48)",
    icon: SlidersHorizontal,
    summary:
      "Aggregates packets into bidirectional flow statistics and host-window connection rates, transforming 30 raw NSL-KDD attributes into a 45-dimensional Float32 feature tensor.",
    inputs: ["PacketEvent batch", "10.0s sliding deque (max 4,000 events)"],
    outputs: ["27 numeric + 3 categorical fields", "45-dim scaled + one-hot matrix"],
    mechanics: [
      "Maps raw TCP flags into NSL-KDD states (SF, S0, REJ, RSTO, SH, OTH).",
      "Computes count, srv_count, serror_rate, rerror_rate, same_srv_rate, and dst_host_* rates.",
      "Transforms rows through the persisted sklearn ColumnTransformer identically to training.",
    ],
  },
  {
    id: "detection",
    step: "03",
    title: "Hybrid Signature + ML/DL",
    subtitle: "Dual Detection Core",
    modulePath: "backend/detection/rules.py + ml_engine.py",
    accent: "#10B981",
    tintBg: "rgba(16, 185, 129, 0.16)",
    border: "rgba(16, 185, 129, 0.48)",
    icon: BrainCircuit,
    summary:
      "Inspects traffic in parallel across deterministic stateful rules and a 4-model ML/DL ensemble so both known flood/scan signatures and novel zero-day anomalies are caught.",
    inputs: ["PacketEvent (Rule Engine)", "45-dim Float32 tensor (ML Engine)"],
    outputs: ["RuleHit (SYN_FLOOD / PORT_SCAN / ICMP_SWEEP)", "RF Binary, RF Multiclass, 1D-CNN, IsoForest"],
    mechanics: [
      "Fuses Random Forest Binary + PyTorch NidsDeep1DCNN (0.4 * RF + 0.6 * CNN).",
      "Random Forest Multiclass classifies Normal, DoS, Probe, R2L, and U2R families.",
      "Isolation Forest normalizes outlier scores via 1 / (1 + exp(8 * decision_score)).",
    ],
  },
  {
    id: "correlator",
    step: "04",
    title: "Alert Correlator",
    subtitle: "Fusion & Deduplication",
    modulePath: "backend/detection/correlator.py",
    accent: "#F59E0B",
    tintBg: "rgba(245, 158, 11, 0.16)",
    border: "rgba(245, 158, 11, 0.48)",
    icon: ShieldAlert,
    summary:
      "Unifies rule hits and ML probability gates into severity-graded alerts while filtering burst duplicates via a per-source 2.5s cooldown cache.",
    inputs: ["RuleHit | None", "ML/DL score bundle + flow_features"],
    outputs: ["Unified SOC AlertItem (UUID + UTC ISO)", "CRITICAL | HIGH | MEDIUM | LOW"],
    mechanics: [
      "Deterministic rules take priority; ML triggers on Multiclass >= 0.50, Binary >= 0.55, or (CNN >= 0.65 & Anomaly >= 0.55).",
      "Escalates DoS/U2R >= 0.90 to CRITICAL; R2L or >= 0.80 to HIGH; Probe or Anomaly >= 0.65 to MEDIUM.",
      "Deduplicates repeated triggers per (src_ip, attack_family, rule_triggered) within 2.5s.",
    ],
  },
  {
    id: "streaming",
    step: "05",
    title: "Storage & Live Stream",
    subtitle: "SQLite + WebSockets",
    modulePath: "backend/storage/database.py + api/routes.py",
    accent: "#C084FC",
    tintBg: "rgba(192, 132, 252, 0.16)",
    border: "rgba(192, 132, 252, 0.48)",
    icon: Database,
    summary:
      "Commits alerts and 1-second traffic counters asynchronously to SQLite while streaming live events over WebSocket into the dashboard's 150ms batched Zustand store.",
    inputs: ["Correlated AlertItem[]", "1.0s pkt/s & bytes/s counters"],
    outputs: ["SQLite (alerts, traffic_stats)", "WS /ws/alerts + REST /api/* + CSV"],
    mechanics: [
      "Async SQLAlchemy + aiosqlite persists forensic history without stalling inference.",
      "Broadcasts initial snapshot plus live incremental alert & stats frames over WebSocket.",
      "Frontend batches updates in 150ms windows for smooth chart rendering.",
    ],
  },
];

const RULE_TABLE = [
  {
    rule: "SYN_FLOOD",
    severity: "CRITICAL",
    family: "DoS",
    window: "5s",
    threshold: "> 50 unacked SYNs (S0/SH) per src or target; decremented by matching ACK/SF",
    color: "#FCA5A5",
  },
  {
    rule: "PORT_SCAN",
    severity: "HIGH",
    family: "Probe",
    window: "10s",
    threshold: "> 15 distinct destination ports contacted from a single source IP",
    color: "#FCD34D",
  },
  {
    rule: "ICMP_SWEEP",
    severity: "MEDIUM",
    family: "Probe",
    window: "10s",
    threshold: "> 12 distinct destination IPs probed via ICMP from a single source IP",
    color: "#67E8F9",
  },
];

function TopologyDiagram({
  selectedId,
  onSelect,
}: {
  selectedId: string;
  onSelect: (id: string) => void;
}) {
  const isSel = (id: string) => selectedId === id;

  return (
    <View className="overflow-hidden rounded-xl border border-[#1E293B] bg-[#040812]/90 p-2">
      <Svg viewBox="0 0 920 220" width="100%" height={185}>
        <Defs>
          <SvgLinearGradient id="pipeCyan" x1="0%" y1="0%" x2="100%" y2="0%">
            <Stop offset="0%" stopColor="#06B6D4" stopOpacity="0.9" />
            <Stop offset="50%" stopColor="#38BDF8" stopOpacity="0.95" />
            <Stop offset="100%" stopColor="#10B981" stopOpacity="0.9" />
          </SvgLinearGradient>
          <SvgLinearGradient id="pipeWarn" x1="0%" y1="0%" x2="100%" y2="0%">
            <Stop offset="0%" stopColor="#38BDF8" stopOpacity="0.85" />
            <Stop offset="100%" stopColor="#F59E0B" stopOpacity="0.95" />
          </SvgLinearGradient>
          <SvgLinearGradient id="pipePurple" x1="0%" y1="0%" x2="100%" y2="0%">
            <Stop offset="0%" stopColor="#F59E0B" stopOpacity="0.9" />
            <Stop offset="100%" stopColor="#C084FC" stopOpacity="0.95" />
          </SvgLinearGradient>
        </Defs>

        {/* Subtle grid dots */}
        {[120, 280, 460, 640, 800].map((gx) => (
          <Line
            key={gx}
            x1={gx}
            y1={16}
            x2={gx}
            y2={204}
            stroke="#111C31"
            strokeWidth={1}
            strokeDasharray="3 5"
          />
        ))}

        {/* Connecting dataflow paths */}
        <Path
          d="M 180 110 L 230 110"
          stroke="url(#pipeCyan)"
          strokeWidth={3}
          fill="none"
        />
        {/* Split from Flow Extractor -> Rules (top) & ML Engine (bottom) */}
        <Path
          d="M 380 110 C 415 110, 415 56, 445 56"
          stroke="url(#pipeWarn)"
          strokeWidth={2.8}
          fill="none"
        />
        <Path
          d="M 380 110 C 415 110, 415 164, 445 164"
          stroke="url(#pipeCyan)"
          strokeWidth={2.8}
          fill="none"
        />
        {/* Converge Rules & ML -> Correlator */}
        <Path
          d="M 605 56 C 632 56, 632 110, 655 110"
          stroke="url(#pipeWarn)"
          strokeWidth={2.8}
          fill="none"
        />
        <Path
          d="M 605 164 C 632 164, 632 110, 655 110"
          stroke="url(#pipeCyan)"
          strokeWidth={2.8}
          fill="none"
        />
        {/* Correlator -> SQLite + WS */}
        <Path
          d="M 785 110 L 820 110"
          stroke="url(#pipePurple)"
          strokeWidth={3}
          fill="none"
        />

        {/* Flow pulses */}
        <Circle cx={205} cy={110} r={4} fill="#67E8F9" />
        <Circle cx={414} cy={83} r={3.5} fill="#FCD34D" />
        <Circle cx={414} cy={137} r={3.5} fill="#6EE7B7" />
        <Circle cx={630} cy={83} r={3.5} fill="#FCD34D" />
        <Circle cx={630} cy={137} r={3.5} fill="#6EE7B7" />
        <Circle cx={802} cy={110} r={4} fill="#D8B4FE" />

        {/* Node 1: Capture */}
        <G onPress={() => onSelect("capture")}>
          <Rect
            x={16}
            y={74}
            width={164}
            height={72}
            rx={14}
            fill={isSel("capture") ? "#0A2536" : "#0D1526"}
            stroke={isSel("capture") ? "#22D3EE" : "#475569"}
            strokeWidth={isSel("capture") ? 2 : 1.4}
          />
          <SvgText x={30} y={98} fill="#67E8F9" fontSize={10.5} fontWeight="bold">
            01 · PACKET INGEST
          </SvgText>
          <SvgText x={30} y={118} fill="#F8FAFC" fontSize={13} fontWeight="bold">
            Scapy AsyncSniffer
          </SvgText>
          <SvgText x={30} y={135} fill="#CBD5E1" fontSize={10.5}>
            IPv4 TCP / UDP / ICMP
          </SvgText>
        </G>

        {/* Node 2: Feature Extractor */}
        <G onPress={() => onSelect("features")}>
          <Rect
            x={230}
            y={74}
            width={150}
            height={72}
            rx={14}
            fill={isSel("features") ? "#0A233A" : "#0D1526"}
            stroke={isSel("features") ? "#38BDF8" : "#475569"}
            strokeWidth={isSel("features") ? 2 : 1.4}
          />
          <SvgText x={244} y={98} fill="#67E8F9" fontSize={10.5} fontWeight="bold">
            02 · FEATURE ENGINE
          </SvgText>
          <SvgText x={244} y={118} fill="#F8FAFC" fontSize={13} fontWeight="bold">
            10s Flow Window
          </SvgText>
          <SvgText x={244} y={135} fill="#CBD5E1" fontSize={10.5}>
            45-dim NSL-KDD Vector
          </SvgText>
        </G>

        {/* Node 3A: Signature Rules */}
        <G onPress={() => onSelect("detection")}>
          <Rect
            x={445}
            y={22}
            width={160}
            height={68}
            rx={14}
            fill={isSel("detection") ? "#2A1E08" : "#0D1526"}
            stroke={isSel("detection") ? "#F59E0B" : "#475569"}
            strokeWidth={isSel("detection") ? 2 : 1.4}
          />
          <SvgText x={459} y={44} fill="#FCD34D" fontSize={10.5} fontWeight="bold">
            03A · SIGNATURE RULES
          </SvgText>
          <SvgText x={459} y={63} fill="#F8FAFC" fontSize={12.5} fontWeight="bold">
            SYN · PortScan · ICMP
          </SvgText>
          <SvgText x={459} y={79} fill="#CBD5E1" fontSize={10.5}>
            Stateful Sliding Deques
          </SvgText>
        </G>

        {/* Node 3B: ML/DL Ensemble */}
        <G onPress={() => onSelect("detection")}>
          <Rect
            x={445}
            y={130}
            width={160}
            height={68}
            rx={14}
            fill={isSel("detection") ? "#082920" : "#0D1526"}
            stroke={isSel("detection") ? "#10B981" : "#475569"}
            strokeWidth={isSel("detection") ? 2 : 1.4}
          />
          <SvgText x={459} y={152} fill="#6EE7B7" fontSize={10.5} fontWeight="bold">
            03B · ML / DL CORE
          </SvgText>
          <SvgText x={459} y={171} fill="#F8FAFC" fontSize={12.5} fontWeight="bold">
            RF + 1D-CNN + IsoForest
          </SvgText>
          <SvgText x={459} y={187} fill="#CBD5E1" fontSize={10.5}>
            0.4 RF + 0.6 CNN + Zero-Day
          </SvgText>
        </G>

        {/* Node 4: Correlator */}
        <G onPress={() => onSelect("correlator")}>
          <Rect
            x={655}
            y={74}
            width={130}
            height={72}
            rx={14}
            fill={isSel("correlator") ? "#271A06" : "#0D1526"}
            stroke={isSel("correlator") ? "#F59E0B" : "#475569"}
            strokeWidth={isSel("correlator") ? 2 : 1.4}
          />
          <SvgText x={667} y={98} fill="#FCD34D" fontSize={10.5} fontWeight="bold">
            04 · FUSION
          </SvgText>
          <SvgText x={667} y={118} fill="#F8FAFC" fontSize={13} fontWeight="bold">
            Correlator
          </SvgText>
          <SvgText x={667} y={135} fill="#CBD5E1" fontSize={10.5}>
            2.5s Cooldown Dedup
          </SvgText>
        </G>

        {/* Node 5: Storage & WebSocket */}
        <G onPress={() => onSelect("streaming")}>
          <Rect
            x={820}
            y={74}
            width={88}
            height={72}
            rx={14}
            fill={isSel("streaming") ? "#201235" : "#0D1526"}
            stroke={isSel("streaming") ? "#C084FC" : "#475569"}
            strokeWidth={isSel("streaming") ? 2 : 1.4}
          />
          <SvgText x={830} y={98} fill="#D8B4FE" fontSize={10.5} fontWeight="bold">
            05 · SOC
          </SvgText>
          <SvgText x={830} y={118} fill="#F8FAFC" fontSize={12.5} fontWeight="bold">
            SQLite
          </SvgText>
          <SvgText x={830} y={135} fill="#CBD5E1" fontSize={10.5}>
            + WS Live
          </SvgText>
        </G>
      </Svg>
    </View>
  );
}

export default function ArchitectureScreen() {
  const isFocused = useIsFocused();
  const { width } = useWindowDimensions();
  const isWide = width >= 920;
  const [selectedId, setSelectedId] = useState<string>("capture");
  const [selectedRule, setSelectedRule] = useState<string | null>("SYN_FLOOD");
  const [selectedSafeguard, setSelectedSafeguard] = useState<string | null>(null);
  const [dualTrackTab, setDualTrackTab] = useState<"rules" | "neural" | "fusion">("fusion");
  const [showHeaderInspector, setShowHeaderInspector] = useState(false);

  const healthQuery = useQuery({
    queryKey: ["system-health"],
    queryFn: fetchHealthStatus,
    refetchInterval: 10000,
    enabled: isFocused,
  });

  const metricsQuery = useQuery({
    queryKey: ["model-metrics"],
    queryFn: fetchModelMetrics,
    staleTime: 30000,
    enabled: isFocused,
  });

  const activeStage =
    PIPELINE_STAGES.find((stage) => stage.id === selectedId) ?? PIPELINE_STAGES[0];
  const activeStageIdx = PIPELINE_STAGES.findIndex((s) => s.id === activeStage.id);
  const cycleStage = () => {
    const nextIdx = (activeStageIdx + 1) % PIPELINE_STAGES.length;
    setSelectedId(PIPELINE_STAGES[nextIdx].id);
  };
  const health = healthQuery.data;
  const metrics = metricsQuery.data;
  const hasSystemIssue = healthQuery.isError || metricsQuery.isError;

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
      <ScrollView
        style={{ flex: 1, backgroundColor: "transparent" }}
        contentContainerStyle={{
          paddingHorizontal: 16,
          paddingTop: 12,
          paddingBottom: 34,
          maxWidth: 1280,
          width: "100%",
          alignSelf: "center",
          gap: 14,
        }}
      >
        {/* Unified Architecture Masthead */}
        <View
          style={SURFACE_CARD_STYLE}
          className="soc-glass overflow-hidden rounded-2xl border"
        >
          <View className="flex-row flex-wrap items-center justify-between gap-3 px-4 py-3.5">
            <Pressable
              onPress={() => setShowHeaderInspector((prev) => !prev)}
              accessibilityRole="button"
              accessibilityState={{ expanded: showHeaderInspector }}
              accessibilityLabel="Toggle architecture live engine summary"
              className="flex-row items-center gap-3.5 rounded-xl border border-transparent pr-2"
            >
              <View
                className="h-14 w-14 items-center justify-center overflow-hidden rounded-xl border border-[#22D3EE]/55"
                style={{ backgroundColor: "#020408" }}
              >
                {isFocused ? (
                  <ElectricLogo
                    src={ARCH_LOGO_SVG}
                    color="#cffafe"
                    glowColor="#06b6d4"
                    scale={0.72}
                    intensity={1.05}
                    glow={1.1}
                    thickness={1.4}
                    strands={4}
                    bend={0.55}
                    crackle={1.35}
                    arcs={1}
                    flicker={0.5}
                    fill={0.14}
                    speed={2.4}
                    interactive={true}
                  />
                ) : (
                  <Workflow size={22} color="#67E8F9" />
                )}
              </View>
              <View>
                <View className="flex-row items-center gap-2">
                  <Text className="text-[22px] font-black tracking-wide text-[#F8FAFC]">
                    NIDS ARCHITECTURE
                  </Text>
                  {showHeaderInspector ? (
                    <ChevronUp size={16} color="#67E8F9" />
                  ) : (
                    <ChevronDown size={16} color="#CBD5E1" />
                  )}
                </View>
                <Text className="mt-0.5 text-[13px] font-medium text-[#CBD5E1]">
                  Real-Time Packet Inspection, Feature Extraction &amp; Hybrid Neural Defense
                </Text>
              </View>
            </Pressable>

            <View className="flex-row flex-wrap items-center gap-2">
              {hasSystemIssue ? (
                <Pressable
                  onPress={() => {
                    void healthQuery.refetch();
                    void metricsQuery.refetch();
                  }}
                  accessibilityRole="button"
                  accessibilityLabel="Retry API telemetry connection"
                  className="flex-row items-center gap-2 rounded-xl border border-[#EF4444]/60 bg-[#EF4444]/15 px-3.5 py-2"
                >
                  <GlitchText
                    mode="slices"
                    trigger="always"
                    speed={0.85}
                    intensity={0.45}
                    offset={4}
                    fontSize={12}
                    fontWeight={700}
                    color="#FCA5A5"
                    shadowColors={["#ef4444", "#06b6d4"]}
                  >
                    API TELEMETRY ISSUE
                  </GlitchText>
                </Pressable>
              ) : (
                <>
                  <Pressable
                    onPress={() => setShowHeaderInspector((prev) => !prev)}
                    accessibilityRole="button"
                    accessibilityLabel="Inspect loaded detection models status"
                    className="min-h-[38px] flex-row items-center gap-1.5 rounded-xl border border-[#10B981]/50 bg-[#10B981]/18 px-3.5 py-1.5"
                  >
                    <ShieldCheck size={14} color="#6EE7B7" />
                    <Text className="text-xs font-bold text-[#6EE7B7]">
                      {health?.models_loaded ? "MODELS ARMED" : "ENGINE CHECK"}
                    </Text>
                  </Pressable>
                  <Pressable
                    onPress={() => setSelectedId("features")}
                    accessibilityRole="button"
                    accessibilityLabel="Jump to feature extractor stage"
                    className="min-h-[38px] flex-row items-center gap-1.5 rounded-xl border border-[#22D3EE]/55 bg-[#06B6D4]/18 px-3.5 py-1.5"
                  >
                    <Cpu size={14} color="#67E8F9" />
                    <Text className="text-xs font-bold text-[#67E8F9]">
                      {metrics ? `${metrics.feature_count} FEATURES · 5 CLASSES` : "HYBRID CORE"}
                    </Text>
                  </Pressable>
                </>
              )}
            </View>
          </View>

          {showHeaderInspector ? (
            <View className="flex-row flex-wrap items-center justify-between gap-2 border-t border-[#334155] bg-[#060912]/90 px-4 py-2.5">
              <Text className="font-mono text-xs font-bold text-[#67E8F9]">
                Capture: {(health?.mode ?? "idle").toUpperCase()} · Models:{" "}
                {health?.models_loaded ? "RF + 1D-CNN + IsoForest Ready" : "Checking"}
              </Text>
              <Pressable
                onPress={() => {
                  void healthQuery.refetch();
                  void metricsQuery.refetch();
                }}
                accessibilityRole="button"
                style={SURFACE_NESTED_STYLE}
                className="rounded-lg border px-3 py-1"
              >
                <Text className="text-xs font-bold text-[#6EE7B7]">
                  Refresh Status
                </Text>
              </Pressable>
            </View>
          ) : null}
        </View>

        {hasSystemIssue ? (
          <SystemStateCard
            state={health?.status === "maintenance" ? "maintenance" : "offline"}
            onRetry={() => {
              void healthQuery.refetch();
              void metricsQuery.refetch();
            }}
          />
        ) : null}

        {/* Interactive Visual Hero Banner Artwork Card */}
        <View
          className="overflow-hidden rounded-2xl border border-[#06B6D4]/30"
          style={{
            height: isWide ? 245 : 210,
            backgroundColor: "#03050B",
          }}
        >
          <Image
            source={HERO_ART}
            resizeMode="cover"
            style={{
              position: "absolute",
              inset: 0,
              width: "100%",
              height: "100%",
            }}
            accessibilityLabel="NIDS Sentinel optical packet pipeline and neural shield visualization"
          />
          <LinearGradient
            colors={[
              "rgba(2, 4, 9, 0.14)",
              "rgba(2, 4, 9, 0.56)",
              "rgba(2, 4, 9, 0.96)",
            ]}
            locations={[0, 0.48, 1]}
            style={{
              flex: 1,
              justifyContent: "flex-end",
              padding: 18,
            }}
          >
            <View className="flex-row flex-wrap items-end justify-between gap-3">
              <View className="max-w-[700px]">
                <View className="mb-1.5 flex-row flex-wrap items-center gap-2">
                  <Pressable
                    onPress={cycleStage}
                    accessibilityRole="button"
                    accessibilityLabel="Step to next NIDS pipeline stage"
                    className="flex-row items-center gap-1.5 rounded-full border border-[#06B6D4]/55 bg-[#06B6D4]/20 px-2.5 py-0.5"
                  >
                    <Sparkles size={11} color="#67E8F9" />
                    <Text className="text-[10px] font-extrabold uppercase tracking-widest text-[#67E8F9]">
                      STAGE {activeStage.step}/05 · NEXT STAGE
                    </Text>
                    <ChevronRight size={11} color="#67E8F9" />
                  </Pressable>
                </View>
                <Text className="text-lg font-black text-[#F9FAFB]">
                  Zero-Blindspot Intrusion Detection Blueprint
                </Text>
                <Text className="mt-1 text-xs leading-4 text-[#CBD5E1]">
                  Every packet passes sequentially through Scapy ingestion, 10s NSL-KDD sliding-window vectorization, dual stateful signature + RF/1D-CNN/IsolationForest inference, and 2.5s cooldown alert correlation.
                </Text>
              </View>

              {metrics ? (
                <View className="flex-row gap-2">
                  <Pressable
                    onPress={() => setSelectedId("detection")}
                    accessibilityRole="button"
                    accessibilityLabel="Inspect 1D-CNN detection stage"
                    className="rounded-xl border border-[#1E293B] bg-[#04070E]/90 px-3 py-2"
                  >
                    <Text className="text-[10px] font-bold uppercase text-[#9CA3AF]">
                      1D-CNN Acc
                    </Text>
                    <Text className="text-base font-black text-[#67E8F9]">
                      {formatPercent(metrics.cnn_accuracy)}
                    </Text>
                  </Pressable>
                  <Pressable
                    onPress={() => setSelectedId("detection")}
                    accessibilityRole="button"
                    accessibilityLabel="Inspect holdout AUC detection stage"
                    className="rounded-xl border border-[#1E293B] bg-[#04070E]/90 px-3 py-2"
                  >
                    <Text className="text-[10px] font-bold uppercase text-[#9CA3AF]">
                      Holdout AUC
                    </Text>
                    <Text className="text-base font-black text-[#6EE7B7]">
                      {metrics.holdout_cnn_auc
                        ? formatPercent(metrics.holdout_cnn_auc)
                        : "N/A"}
                    </Text>
                  </Pressable>
                </View>
              ) : null}
            </View>
          </LinearGradient>
        </View>

        {/* Interactive Pipeline Topology + 5 Stage Selector */}
        <LinearGradient
          colors={["rgba(10, 15, 28, 0.90)", "rgba(5, 8, 16, 0.95)"]}
          className="rounded-2xl border border-[#1E293B] p-4"
        >
          <View className="mb-3 flex-row flex-wrap items-center justify-between gap-2">
            <View className="flex-row items-center gap-2">
              <GitBranch size={16} color="#06B6D4" />
              <Text className="text-sm font-bold text-[#F9FAFB]">
                End-to-End Signal Topology (Tap Any Node or Stage)
              </Text>
            </View>
            <Text className="text-xs text-[#9CA3AF]">
              1.0s async loop · 10.0s window · 150ms UI batching
            </Text>
          </View>

          <TopologyDiagram selectedId={activeStage.id} onSelect={setSelectedId} />

          <View className={`mt-3.5 ${isWide ? "flex-row items-stretch gap-2" : "gap-2"}`}>
            {PIPELINE_STAGES.map((stage, idx) => {
              const selected = stage.id === activeStage.id;
              const Icon = stage.icon;
              return (
                <React.Fragment key={stage.id}>
                  <Pressable
                    onPress={() => setSelectedId(stage.id)}
                    accessibilityRole="button"
                    accessibilityState={{ selected }}
                    accessibilityLabel={`Inspect architecture stage ${stage.step}: ${stage.title}`}
                    className="rounded-xl border p-3.5"
                    style={{
                      flex: isWide ? 1 : undefined,
                      backgroundColor: selected
                        ? stage.tintBg
                        : SOC_COLORS.bgNested,
                      borderColor: selected ? stage.accent : SOC_COLORS.borderSubtle,
                    }}
                  >
                    <View className="flex-row items-center justify-between">
                      <Text
                        className="text-xs font-black tracking-wider"
                        style={{ color: stage.accent }}
                      >
                        STAGE {stage.step}
                      </Text>
                      <View
                        className="h-8 w-8 items-center justify-center rounded-lg"
                        style={{ backgroundColor: stage.tintBg }}
                      >
                        <Icon size={16} color={stage.accent} />
                      </View>
                    </View>
                    <Text className="mt-2.5 text-[15px] font-bold text-[#F8FAFC]">
                      {stage.title}
                    </Text>
                    <Text className="mt-0.5 text-xs font-medium text-[#CBD5E1]">
                      {stage.subtitle}
                    </Text>
                  </Pressable>

                  {idx < PIPELINE_STAGES.length - 1 ? (
                    <View className="items-center justify-center">
                      {isWide ? (
                        <ChevronRight size={16} color="#94A3B8" />
                      ) : (
                        <ArrowDown size={15} color="#94A3B8" />
                      )}
                    </View>
                  ) : null}
                </React.Fragment>
              );
            })}
          </View>

          {/* Selected Stage Inspector */}
          <View
            className="mt-4 rounded-xl border p-4"
            style={{
              backgroundColor: SOC_COLORS.bgNested,
              borderColor: activeStage.accent,
            }}
          >
            <View className="flex-row flex-wrap items-center justify-between gap-2">
              <View className="flex-row items-center gap-2">
                <activeStage.icon size={18} color={activeStage.accent} />
                <Text className="text-base font-bold text-[#F8FAFC]">
                  {activeStage.step} · {activeStage.title}
                </Text>
              </View>
              <View
                className="rounded-lg border px-3 py-1"
                style={{
                  backgroundColor: activeStage.tintBg,
                  borderColor: activeStage.border,
                }}
              >
                <Text
                  className="font-mono text-xs font-bold"
                  style={{ color: activeStage.accent }}
                >
                  {activeStage.modulePath}
                </Text>
              </View>
            </View>

            <Text className="mt-2.5 text-[13px] leading-5 text-[#E2E8F0]">
              {activeStage.summary}
            </Text>

            <View className={`mt-3.5 gap-3 ${isWide ? "flex-row" : ""}`}>
              <View
                style={SURFACE_CARD_STYLE}
                className="flex-1 rounded-xl border p-3.5"
              >
                <Text className="text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
                  Inputs &amp; Outputs
                </Text>
                {activeStage.inputs.map((inp) => (
                  <Text key={inp} className="mt-2 text-[13px] font-medium text-[#67E8F9]">
                    IN · {inp}
                  </Text>
                ))}
                {activeStage.outputs.map((out) => (
                  <Text key={out} className="mt-1.5 text-[13px] font-medium text-[#6EE7B7]">
                    OUT · {out}
                  </Text>
                ))}
              </View>

              <View
                style={SURFACE_CARD_STYLE}
                className="flex-[1.5] rounded-xl border p-3.5"
              >
                <Text className="text-xs font-bold uppercase tracking-wider text-[#CBD5E1]">
                  Internal Mechanics
                </Text>
                {activeStage.mechanics.map((item) => (
                  <Text key={item} className="mt-2 text-[13px] leading-5 text-[#F8FAFC]">
                    • {item}
                  </Text>
                ))}
              </View>
            </View>
          </View>
        </LinearGradient>

        {/* Interactive Dual-Core Visual Showcase + Ensemble Math */}
        <View className={isWide ? "flex-row gap-3.5" : "gap-3.5"}>
          {/* Interactive Visual Isometric Illustration of Dual Detection */}
          <View
            className="overflow-hidden rounded-2xl border border-[#10B981]/30"
            style={{
              flex: isWide ? 1 : undefined,
              minHeight: 300,
              backgroundColor: "#03050B",
            }}
          >
            <Image
              source={HYBRID_CORE_ART}
              resizeMode="cover"
              style={{
                position: "absolute",
                inset: 0,
                width: "100%",
                height: "100%",
              }}
              accessibilityLabel="Dual-track signature shield and deep neural network detection diagram"
            />
            <LinearGradient
              colors={[
                "rgba(2, 4, 9, 0.08)",
                "rgba(2, 4, 9, 0.50)",
                "rgba(2, 4, 9, 0.97)",
              ]}
              locations={[0, 0.5, 1]}
              style={{
                flex: 1,
                justifyContent: "flex-end",
                padding: 16,
              }}
            >
              <View className="mb-2 flex-row flex-wrap gap-1.5">
                {([
                  { id: "rules", label: "Signature Track", color: "#FCD34D" },
                  { id: "neural", label: "Neural Track", color: "#6EE7B7" },
                  { id: "fusion", label: "Fusion Gate", color: "#67E8F9" },
                ] as const).map((tab) => {
                  const selected = dualTrackTab === tab.id;
                  return (
                    <Pressable
                      key={tab.id}
                      onPress={() => setDualTrackTab(tab.id)}
                      accessibilityRole="button"
                      accessibilityState={{ selected }}
                      className="rounded-full border px-2.5 py-0.5"
                      style={{
                        backgroundColor: selected
                          ? "rgba(8, 12, 22, 0.92)"
                          : "rgba(4, 7, 14, 0.65)",
                        borderColor: selected ? tab.color : "#334155",
                      }}
                    >
                      <Text
                        className="text-[10px] font-extrabold uppercase tracking-wider"
                        style={{ color: selected ? tab.color : "#94A3B8" }}
                      >
                        {tab.label}
                      </Text>
                    </Pressable>
                  );
                })}
              </View>
              <Text className="text-base font-extrabold text-[#F9FAFB]">
                {dualTrackTab === "rules"
                  ? "Track A · Stateful Signature Deques"
                  : dualTrackTab === "neural"
                  ? "Track B · RF + 1D-CNN + IsoForest"
                  : "Stateful Rules + Neural Core Fusion"}
              </Text>
              <Text className="mt-0.5 text-xs leading-4 text-[#CBD5E1]">
                {dualTrackTab === "rules"
                  ? "Deterministic O(1) sliding time windows flag SYN floods (5s), port sweeps (10s), and ICMP host scans (10s) with zero ML lag."
                  : dualTrackTab === "neural"
                  ? "Scores 45-dim NSL-KDD tensors across Random Forest multiclass, PyTorch 1D-CNN sequence weights, and Isolation Forest novelty."
                  : "Deterministic signature counters run side-by-side with Random Forest, 1D-CNN, and Isolation Forest before converging inside the Alert Correlator."}
              </Text>
            </LinearGradient>
          </View>

          {/* Ensemble Math & Interactive Signature Rules */}
          <LinearGradient
            colors={["rgba(11, 16, 29, 0.95)", "rgba(7, 11, 20, 0.98)"]}
            style={{
              flex: isWide ? 1.15 : undefined,
              borderColor: SOC_COLORS.borderSubtle,
              borderTopColor: SOC_COLORS.borderSpecularTop,
            }}
            className="rounded-2xl border p-4"
          >
            <View className="flex-row items-center justify-between">
              <View className="flex-row items-center gap-2">
                <BrainCircuit size={18} color="#6EE7B7" />
                <Text className="text-[15px] font-bold text-[#F8FAFC]">
                  ML / DL Ensemble Decision Gate
                </Text>
              </View>
              {metricsQuery.isLoading ? (
                <ActivityIndicator size="small" color="#22D3EE" />
              ) : null}
            </View>

            <Pressable
              onPress={() => setSelectedId("correlator")}
              accessibilityRole="button"
              accessibilityLabel="Inspect correlator decision gate stage"
              style={SURFACE_NESTED_STYLE}
              className="mt-3 gap-2 rounded-xl border p-3.5"
            >
              <Text className="text-[13px] font-bold text-[#67E8F9]">
                Weighted Binary Score = 0.4 × RF_Binary + 0.6 × 1D-CNN
              </Text>
              <Text className="text-[13px] leading-5 text-[#F8FAFC]">
                • Attack fires on Multiclass != Normal (&ge; 0.50), Weighted Binary &ge; 0.55, or (CNN &ge; 0.65 &amp; Anomaly &ge; 0.55).
              </Text>
              <Text className="text-[13px] leading-5 text-[#E2E8F0]">
                • Isolation Forest maps outlier score via 1 / (1 + exp(8 × decision_score)).
              </Text>
            </Pressable>

            {metrics ? (
              <View className="mt-3 flex-row flex-wrap gap-2.5">
                <Pressable
                  onPress={() => setSelectedId("features")}
                  accessibilityRole="button"
                  style={SURFACE_NESTED_STYLE}
                  className="min-w-[130px] flex-1 rounded-xl border p-3.5"
                >
                  <Text className="text-xs font-bold uppercase text-[#CBD5E1]">
                    Dataset
                  </Text>
                  <Text className="mt-1 text-sm font-bold text-[#F8FAFC]">
                    {metrics.dataset_source ?? "NSL-KDD"}
                  </Text>
                  <Text className="mt-0.5 text-xs font-medium text-[#CBD5E1]">
                    {formatCompactNumber(metrics.train_samples)} train rows
                  </Text>
                </Pressable>
                <Pressable
                  onPress={() => setSelectedId("detection")}
                  accessibilityRole="button"
                  style={SURFACE_NESTED_STYLE}
                  className="min-w-[130px] flex-1 rounded-xl border p-3.5"
                >
                  <Text className="text-xs font-bold uppercase text-[#CBD5E1]">
                    RF + 1D-CNN Val
                  </Text>
                  <Text className="mt-1 text-sm font-bold text-[#6EE7B7]">
                    {formatPercent(metrics.binary_accuracy)} /{" "}
                    {formatPercent(metrics.cnn_accuracy)}
                  </Text>
                  <Text className="mt-0.5 text-xs font-medium text-[#CBD5E1]">
                    IsoForest AUC:{" "}
                    {metrics.isolation_forest_auc
                      ? formatPercent(metrics.isolation_forest_auc)
                      : "N/A"}
                  </Text>
                </Pressable>
              </View>
            ) : null}

            {/* Interactive Stateful Rule Matrix */}
            <View className="mt-3.5 gap-2">
              <View className="flex-row items-center justify-between">
                <View className="flex-row items-center gap-2">
                  <Network size={15} color="#FCD34D" />
                  <Text className="text-[13px] font-bold text-[#F8FAFC]">
                    Stateful Signature Thresholds
                  </Text>
                </View>
                <Text className="text-xs font-semibold text-[#CBD5E1]">
                  Tap rule to expand
                </Text>
              </View>
              {RULE_TABLE.map((item) => {
                const isOpen = selectedRule === item.rule;
                return (
                  <Pressable
                    key={item.rule}
                    onPress={() => setSelectedRule(isOpen ? null : item.rule)}
                    accessibilityRole="button"
                    accessibilityState={{ expanded: isOpen }}
                    className="rounded-xl border px-3.5 py-2.5"
                    style={{
                      backgroundColor: isOpen
                        ? SOC_COLORS.bgSurfaceHover
                        : SOC_COLORS.bgNested,
                      borderColor: isOpen ? item.color : SOC_COLORS.borderSubtle,
                    }}
                  >
                    <View className="flex-row items-center justify-between">
                      <Text
                        className="text-[13px] font-extrabold tracking-wide"
                        style={{ color: item.color }}
                      >
                        {item.rule} · {item.severity}
                      </Text>
                      <Text className="text-xs font-semibold text-[#CBD5E1]">
                        {item.family} ({item.window})
                      </Text>
                    </View>
                    <Text className="mt-1 text-xs leading-5 text-[#E2E8F0]">
                      {item.threshold}
                    </Text>
                    {isOpen ? (
                      <Text className="mt-2 border-t border-[#334155] pt-2 font-mono text-xs text-[#67E8F9]">
                        Evaluated in backend/detection/rules.py · Deduplicated per (src_ip, family, rule) over 2.5s cooldown.
                      </Text>
                    ) : null}
                  </Pressable>
                );
              })}
            </View>
          </LinearGradient>
        </View>

        {/* Interactive System Safeguards & Transport Strip */}
        <LinearGradient
          colors={["rgba(11, 16, 29, 0.95)", "rgba(7, 11, 20, 0.98)"]}
          style={{
            borderColor: SOC_COLORS.borderSubtle,
            borderTopColor: SOC_COLORS.borderSpecularTop,
          }}
          className="rounded-2xl border p-4"
        >
          <View className="flex-row items-center justify-between gap-2">
            <View className="flex-row items-center gap-2">
              <Layers size={18} color="#67E8F9" />
              <Text className="text-[15px] font-bold text-[#F8FAFC]">
                Runtime Safeguards &amp; API Transport
              </Text>
            </View>
            <Text className="text-xs font-semibold text-[#CBD5E1]">
              Tap card to inspect specs
            </Text>
          </View>
          <View className={`mt-3 gap-3 ${isWide ? "flex-row" : ""}`}>
            {[
              {
                id: "memory",
                title: "Bounded Memory State",
                color: "#67E8F9",
                summary:
                  "Hard caps across all buffers: Scapy queue (2,000), flow deque (4,000), rule deques (1,000/key, 2,048 keys), and stats history (120 ticks).",
                detail:
                  "Prevents unbounded RAM growth during high-rate packet bursts or synthetic stress tests.",
              },
              {
                id: "sqlite",
                title: "SQLite + Async Persistence",
                color: "#6EE7B7",
                summary:
                  "Alerts and 1s telemetry snapshots persist via SQLAlchemy + aiosqlite into nids_sentinel.db without blocking live packet scoring.",
                detail:
                  "Parameterized SQLAlchemy ORM queries + escaped LIKE wildcards block SQL injection on alert lookups.",
              },
              {
                id: "transport",
                title: "REST + WebSocket Transport",
                color: "#D8B4FE",
                summary:
                  "/ws/alerts pushes real-time detections; REST serves /api/alerts, /api/stats, /api/metrics, /api/capture/mode, and /api/export/csv.",
                detail:
                  "Origin-restricted CORS, strict Pydantic validation, and bounded WS frames protect all API endpoints.",
              },
            ].map((card) => {
              const isOpen = selectedSafeguard === card.id;
              return (
                <Pressable
                  key={card.id}
                  onPress={() =>
                    setSelectedSafeguard(isOpen ? null : card.id)
                  }
                  accessibilityRole="button"
                  accessibilityState={{ expanded: isOpen }}
                  className="flex-1 rounded-xl border p-3.5"
                  style={{
                    backgroundColor: isOpen
                      ? SOC_COLORS.bgSurfaceHover
                      : SOC_COLORS.bgNested,
                    borderColor: isOpen ? card.color : SOC_COLORS.borderSubtle,
                  }}
                >
                  <Text
                    className="text-sm font-bold"
                    style={{ color: card.color }}
                  >
                    {card.title}
                  </Text>
                  <Text className="mt-1.5 text-[13px] leading-5 text-[#E2E8F0]">
                    {card.summary}
                  </Text>
                  {isOpen ? (
                    <Text className="mt-2.5 border-t border-[#334155] pt-2 font-mono text-xs text-[#F8FAFC]">
                      {card.detail}
                    </Text>
                  ) : null}
                </Pressable>
              );
            })}
          </View>
        </LinearGradient>

        {/* Interactive Live Life of NIDS Pipeline Visualizer */}
        <ArchitectureLiveVisualizer isActive={isFocused} />
      </ScrollView>
    </SafeAreaView>
  );
}
