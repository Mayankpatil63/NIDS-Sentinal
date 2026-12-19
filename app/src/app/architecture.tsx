import React, { useEffect, useRef, useState } from "react";
import {
  ActivityIndicator,
  Platform,
  Pressable,
  ScrollView,
  Text,
  TextInput,
  View,
  useWindowDimensions,
} from "react-native";
import { useIsFocused } from "@react-navigation/native";
import { useQuery, useQueryClient } from "@tanstack/react-query";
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
  Workflow,
} from "lucide-react-native";
import type { ComponentType } from "react";
import { SafeAreaView } from "react-native-safe-area-context";
import ArchitectureLiveVisualizer from "@/components/ArchitectureLiveVisualizer";
import ArchitectureModelDiagnostics from "@/components/ArchitectureModelDiagnostics";
import ArchitectureRuleAndAllowlistPanel from "@/components/ArchitectureRuleAndAllowlistPanel";
import ElectricLogo from "@/components/ElectricLogo";
import GlitchText from "@/components/GlitchText";
import {
  fetchDetectionRules,
  fetchHealthStatus,
  fetchModelMetrics,
  fetchRetrainStatus,
  fetchSensors,
  fetchSystemProfile,
  postCaptureMode,
  triggerModelRetrain,
  updateRuleThresholds,
  uploadDatasetFile,
} from "@/lib/api";
import { formatCompactNumber, formatPercent } from "@/lib/format";
import { SOC_COLORS, SURFACE_CARD_STYLE, SURFACE_NESTED_STYLE } from "@/lib/theme";
import { useNidsStore } from "@/store/useNidsStore";
import type { DetectionRuleSpec, RuleThresholdKey } from "@/types/nids";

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
    title: "1. Watch Network Traffic",
    subtitle: "Live Traffic Reader",
    modulePath: "backend/capture/sniffer.py",
    accent: "#06B6D4",
    tintBg: "rgba(6, 182, 212, 0.16)",
    border: "rgba(6, 182, 212, 0.48)",
    icon: Radio,
    summary:
      "Quietly watches network traffic entering and leaving your computer in the background without slowing down the dashboard.",
    inputs: ["Live network packets", "Ports, addresses & packet size"],
    outputs: ["Temporary buffer (up to 2,000 packets)", "Clean connection summary"],
    mechanics: [
      "Reads up to 500 packets every second in a background thread.",
      "Identifies everyday services like web browsing (HTTP), SSH, DNS, and email.",
      "Drops the oldest buffered packets during heavy spikes to keep your computer fast.",
    ],
  },
  {
    id: "features",
    step: "02",
    title: "2. Summarize Connections",
    subtitle: "10-Second Traffic Window",
    modulePath: "backend/capture/flow_extractor.py",
    accent: "#38BDF8",
    tintBg: "rgba(56, 189, 248, 0.16)",
    border: "rgba(56, 189, 248, 0.48)",
    icon: SlidersHorizontal,
    summary:
      "Groups raw packets into simple connection measurements—like how fast a device is sending requests and how many errors occurred—so the AI can understand it.",
    inputs: ["Recent packet batch", "Last 10 seconds of traffic"],
    outputs: ["30 connection measurements", "45 AI-ready numbers"],
    mechanics: [
      "Labels whether connections succeeded, timed out, or were rejected.",
      "Counts how often each device connects and whether it repeats errors.",
      "Formats numbers identically to how the AI models were trained.",
    ],
  },
  {
    id: "detection",
    step: "03",
    title: "3. Check Rules & AI Models",
    subtitle: "Two-Layer Threat Check",
    modulePath: "backend/detection/rules.py + ml_engine.py",
    accent: "#10B981",
    tintBg: "rgba(16, 185, 129, 0.16)",
    border: "rgba(16, 185, 129, 0.48)",
    icon: BrainCircuit,
    summary:
      "Checks every connection with both strict security rules (for known floods and scans) and 4 trained AI models (to spot unfamiliar or sneaky attacks).",
    inputs: ["Live packets (Security Rules)", "45 connection numbers (AI Models)"],
    outputs: ["Rule match (Flood / Port Scan / Ping Sweep)", "4 AI threat & anomaly scores"],
    mechanics: [
      "Combines Random Forest and Deep Learning (1D-CNN) to decide Safe vs Threat.",
      "Attack Classifier sorts threats into Flood, Port Scan, Login Attack, or Admin Takeover.",
      "Unusual Behavior model flags strange traffic that looks nothing like normal activity.",
    ],
  },
  {
    id: "correlator",
    step: "04",
    title: "4. Score Risk & Prevent Spam",
    subtitle: "Alert Ranking & Cooldown",
    modulePath: "backend/detection/correlator.py",
    accent: "#F59E0B",
    tintBg: "rgba(245, 158, 11, 0.16)",
    border: "rgba(245, 158, 11, 0.48)",
    icon: ShieldAlert,
    summary:
      "Combines the rule and AI scores to pick a clear risk level (Low to Critical), while merging repeat warnings from the same device every 2.5 seconds.",
    inputs: ["Rule match (if any)", "AI threat scores & traffic details"],
    outputs: ["Clear threat alert with ID & timestamp", "Risk level: CRITICAL | HIGH | MEDIUM | LOW"],
    mechanics: [
      "Triggers an alert if a security rule matches or AI threat confidence crosses the safety limit.",
      "Assigns Critical for severe floods/takeovers, High for login attacks, and Medium for scans.",
      "Waits 2.5 seconds before repeating the same warning for the same source IP.",
    ],
  },
  {
    id: "streaming",
    step: "05",
    title: "5. Save History & Show Live",
    subtitle: "Local Database + Live Feed",
    modulePath: "backend/storage/database.py + api/routes.py",
    accent: "#C084FC",
    tintBg: "rgba(192, 132, 252, 0.16)",
    border: "rgba(192, 132, 252, 0.48)",
    icon: Database,
    summary:
      "Saves alerts and traffic speed to your local database and sends live updates straight to your screen without requiring page refreshes.",
    inputs: ["Scored threat alerts", "Traffic speed every second"],
    outputs: ["Saved alert history (SQLite)", "Live dashboard stream & CSV export"],
    mechanics: [
      "Saves alerts in the background so scanning never pauses.",
      "Streams new alerts and live speed numbers straight to your browser.",
      "Groups rapid updates smoothly so charts stay easy to read.",
    ],
  },
];

const RULE_COLOR_MAP: Record<string, string> = {
  SYN_FLOOD: "#FCA5A5",
  SQLI_SIGNATURE: "#F87171",
  BRUTE_FORCE: "#FB923C",
  PORT_SCAN: "#FCD34D",
  ICMP_SWEEP: "#67E8F9",
};

const DEFAULT_RULES: DetectionRuleSpec[] = [
  {
    rule: "SYN_FLOOD",
    severity: "CRITICAL",
    family: "DoS",
    window_sec: 5,
    threshold: 50,
    threshold_key: "syn_flood_threshold",
    description: "> 50 unacked SYNs (S0/SH) per src or target; decremented by matching ACK/SF",
    hits: 0,
  },
  {
    rule: "SQLI_SIGNATURE",
    severity: "CRITICAL",
    family: "R2L",
    window_sec: 0,
    threshold: null,
    threshold_key: null,
    description: "Payload regex match for UNION SELECT, OR '1'='1, DROP TABLE, SLEEP(), or --",
    hits: 0,
  },
  {
    rule: "BRUTE_FORCE",
    severity: "HIGH",
    family: "R2L",
    window_sec: 15,
    threshold: 8,
    threshold_key: "brute_force_threshold",
    description: "> 8 auth-port retries/HTTP 401/403 in 15s (or >= 5 failed logins)",
    hits: 0,
  },
  {
    rule: "PORT_SCAN",
    severity: "HIGH",
    family: "Probe",
    window_sec: 10,
    threshold: 15,
    threshold_key: "port_scan_threshold",
    description: "> 15 distinct destination ports contacted from a single source IP",
    hits: 0,
  },
  {
    rule: "ICMP_SWEEP",
    severity: "MEDIUM",
    family: "Probe",
    window_sec: 10,
    threshold: 12,
    threshold_key: "icmp_sweep_threshold",
    description: "> 12 distinct destination IPs probed via ICMP from a single source IP",
    hits: 0,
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
            01 · WATCH TRAFFIC
          </SvgText>
          <SvgText x={30} y={118} fill="#F8FAFC" fontSize={13} fontWeight="bold">
            Live Traffic Reader
          </SvgText>
          <SvgText x={30} y={135} fill="#CBD5E1" fontSize={10.5}>
            TCP, UDP &amp; ICMP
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
            02 · SUMMARIZE DATA
          </SvgText>
          <SvgText x={244} y={118} fill="#F8FAFC" fontSize={13} fontWeight="bold">
            10s Traffic Window
          </SvgText>
          <SvgText x={244} y={135} fill="#CBD5E1" fontSize={10.5}>
            45 Connection Signals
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
            03A · SECURITY RULES
          </SvgText>
          <SvgText x={459} y={63} fill="#F8FAFC" fontSize={12.5} fontWeight="bold">
            Flood · Scan · Ping
          </SvgText>
          <SvgText x={459} y={79} fill="#CBD5E1" fontSize={10.5}>
            Fast Timed Rules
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
            03B · AI MODELS
          </SvgText>
          <SvgText x={459} y={171} fill="#F8FAFC" fontSize={12.5} fontWeight="bold">
            4-Model AI Team
          </SvgText>
          <SvgText x={459} y={187} fill="#CBD5E1" fontSize={10.5}>
            Known + Unusual Threats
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

function UtilizationBar({
  label,
  value,
  max,
  color,
  unit = "",
}: {
  label: string;
  value: number;
  max: number;
  color: string;
  unit?: string;
}) {
  const safeMax = Math.max(1, max);
  const ratio = Math.min(1, Math.max(0, value / safeMax));
  const pct = Math.round(ratio * 100);
  return (
    <View className="mt-2 gap-1">
      <View className="flex-row items-center justify-between">
        <Text className="font-mono text-[11px] font-semibold text-[#CBD5E1]">
          {label}
        </Text>
        <Text className="font-mono text-[11px] font-bold" style={{ color }}>
          {formatCompactNumber(value)} / {formatCompactNumber(safeMax)}
          {unit ? ` ${unit}` : ""} ({pct}%)
        </Text>
      </View>
      <View className="h-1.5 w-full overflow-hidden rounded-full bg-[#0F172A]">
        <View
          className="h-full rounded-full"
          style={{ width: `${Math.max(pct, value > 0 ? 4 : 0)}%`, backgroundColor: color }}
        />
      </View>
    </View>
  );
}

export default function ArchitectureScreen() {
  const isFocused = useIsFocused();
  const queryClient = useQueryClient();
  const { width } = useWindowDimensions();
  const isWide = width >= 920;
  const [selectedId, setSelectedId] = useState<string>("capture");
  const [selectedRule, setSelectedRule] = useState<string | null>("SYN_FLOOD");
  const [selectedSafeguard, setSelectedSafeguard] = useState<string | null>(null);
  const [dualTrackTab, setDualTrackTab] = useState<"rules" | "neural" | "fusion">("fusion");
  const [showHeaderInspector, setShowHeaderInspector] = useState(false);
  const [uploadedDataset, setUploadedDataset] = useState<{
    filename: string;
    rows: number;
  } | null>(null);
  const [fastRetrainMode, setFastRetrainMode] = useState(true);
  const [retrainMessage, setRetrainMessage] = useState<string | null>(null);
  const [isRetrainSubmitting, setIsRetrainSubmitting] = useState(false);
  const [selectedInterface, setSelectedInterface] = useState<string>("");
  const [isSwitchingInterface, setIsSwitchingInterface] = useState(false);
  const [interfaceMessage, setInterfaceMessage] = useState<string | null>(null);
  const [thresholdDrafts, setThresholdDrafts] = useState<Record<string, string>>({});
  const [ruleTuningMessage, setRuleTuningMessage] = useState<string | null>(null);

  const authEnabled = useNidsStore((s) => s.authEnabled);
  const userRole = useNidsStore((s) => s.userRole);
  const openLoginModal = useNidsStore((s) => s.openLoginModal);
  const isReadOnly = authEnabled && userRole !== "admin";

  const healthQuery = useQuery({
    queryKey: ["system-health"],
    queryFn: fetchHealthStatus,
    refetchInterval: 10000,
    enabled: isFocused,
  });

  const systemProfileQuery = useQuery({
    queryKey: ["system-profile"],
    queryFn: fetchSystemProfile,
    refetchInterval: 3000,
    enabled: isFocused,
  });

  const metricsQuery = useQuery({
    queryKey: ["model-metrics"],
    queryFn: fetchModelMetrics,
    staleTime: 30000,
    enabled: isFocused,
  });

  const rulesQuery = useQuery({
    queryKey: ["detection-rules"],
    queryFn: fetchDetectionRules,
    refetchInterval: 5000,
    enabled: isFocused,
  });

  const sensorsQuery = useQuery({
    queryKey: ["sensor-fleet"],
    queryFn: fetchSensors,
    refetchInterval: 5000,
    enabled: isFocused,
  });

  const retrainStatusQuery = useQuery({
    queryKey: ["model-retrain-status"],
    queryFn: fetchRetrainStatus,
    enabled: isFocused,
    refetchInterval: (q) => (q.state.data?.state === "running" ? 1000 : 15000),
  });

  const retrainState = retrainStatusQuery.data;
  const lastCompletedRetrainRef = useRef<string | null>(null);

  useEffect(() => {
    if (retrainState?.state === "completed") {
      const completedKey = retrainState.completed_at ?? "completed";
      if (lastCompletedRetrainRef.current === completedKey) {
        return;
      }
      lastCompletedRetrainRef.current = completedKey;
      void queryClient.invalidateQueries({ queryKey: ["model-metrics"] });
      void queryClient.invalidateQueries({ queryKey: ["system-health"] });
      void queryClient.invalidateQueries({ queryKey: ["training-history"] });
    }
  }, [queryClient, retrainState?.completed_at, retrainState?.state]);

  useEffect(() => {
    const activeIface = systemProfileQuery.data?.capture_interface;
    if (activeIface && activeIface !== "protected" && activeIface !== "auto/default" && !selectedInterface) {
      setSelectedInterface(activeIface.startsWith("auto/all") ? "all" : activeIface);
    }
  }, [selectedInterface, systemProfileQuery.data?.capture_interface]);

  const handleSwitchInterface = async () => {
    if (isReadOnly) {
      openLoginModal();
      return;
    }
    const targetIface = selectedInterface.trim() || systemProfileQuery.data?.available_interfaces?.[0]?.name;
    if (!targetIface) return;
    setIsSwitchingInterface(true);
    setInterfaceMessage(null);
    try {
      const res = await postCaptureMode("live", targetIface);
      setInterfaceMessage(
        res.fallback_reason
          ? `Fallback to ${res.mode}: ${res.fallback_reason}`
          : `Live capture switched to ${res.interface ?? targetIface}`
      );
      void systemProfileQuery.refetch();
      void healthQuery.refetch();
    } catch (err) {
      setInterfaceMessage(
        err instanceof Error ? err.message : "Failed to switch capture interface."
      );
    } finally {
      setIsSwitchingInterface(false);
    }
  };

  const handlePickAndUploadCsv = () => {
    if (isReadOnly) {
      openLoginModal();
      return;
    }
    if (Platform.OS !== "web" || typeof document === "undefined") return;
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".csv,.txt";
    input.onchange = async () => {
      const file = input.files?.[0];
      if (!file) return;
      setIsRetrainSubmitting(true);
      setRetrainMessage(null);
      try {
        const res = await uploadDatasetFile(file);
        setUploadedDataset({ filename: res.filename, rows: res.rows });
        setRetrainMessage(
          `Uploaded ${res.filename} (${res.rows} rows). Ready to retrain.`
        );
      } catch (err) {
        setRetrainMessage(
          err instanceof Error ? err.message : "Dataset upload failed."
        );
      } finally {
        setIsRetrainSubmitting(false);
      }
    };
    input.click();
  };

  const handleStartRetrain = async () => {
    if (isReadOnly) {
      openLoginModal();
      return;
    }
    setIsRetrainSubmitting(true);
    setRetrainMessage(null);
    try {
      await triggerModelRetrain(uploadedDataset?.filename ?? null, fastRetrainMode);
      setRetrainMessage(
        fastRetrainMode
          ? "Fast retrain started (6 CNN epochs / 25k stratified cap). Hot-reload runs on completion."
          : "Full retrain started (up to 14 CNN epochs / full dataset). Hot-reload runs on completion."
      );
      void retrainStatusQuery.refetch();
    } catch (err) {
      setRetrainMessage(
        err instanceof Error ? err.message : "Failed to start model retraining."
      );
    } finally {
      setIsRetrainSubmitting(false);
    }
  };

  const activeStage =
    PIPELINE_STAGES.find((stage) => stage.id === selectedId) ?? PIPELINE_STAGES[0];
  const health = healthQuery.data;
  const sysProfile = systemProfileQuery.data;
  const liveCounters = sysProfile?.live_counters;
  const pipelineCaps = sysProfile?.pipeline_caps;
  const metrics = metricsQuery.data;
  const activeRules = rulesQuery.data?.items?.length ? rulesQuery.data.items : DEFAULT_RULES;
  const sensors = sensorsQuery.data?.items ?? [];
  const hasSystemIssue = healthQuery.isError || metricsQuery.isError;

  const handleSaveRuleThreshold = async (
    ruleName: string,
    key: RuleThresholdKey
  ) => {
    if (isReadOnly) {
      openLoginModal();
      return;
    }
    const raw = (thresholdDrafts[ruleName] ?? "").trim();
    const parsed = Number(raw);
    if (!Number.isInteger(parsed) || parsed < 1) {
      setRuleTuningMessage("Threshold must be a positive integer >= 1.");
      return;
    }
    setRuleTuningMessage(null);
    try {
      await updateRuleThresholds({ [key]: parsed });
      setRuleTuningMessage(`Updated ${ruleName} threshold to ${parsed}.`);
      void rulesQuery.refetch();
    } catch (err) {
      setRuleTuningMessage(
        err instanceof Error ? err.message : "Failed to update rule threshold."
      );
    }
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
                    HOW NIDS SENTINEL WORKS
                  </Text>
                  {showHeaderInspector ? (
                    <ChevronUp size={16} color="#67E8F9" />
                  ) : (
                    <ChevronDown size={16} color="#CBD5E1" />
                  )}
                </View>
                <Text className="mt-0.5 text-[13px] font-medium text-[#CBD5E1]">
                  Step-by-step look at how traffic is checked, scored by AI, and turned into alerts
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
                      {health?.models_loaded ? "AI MODELS READY" : "CHECKING ENGINE"}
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
                      {metrics ? `${metrics.feature_count} SIGNALS · 5 CATEGORIES` : "AI + RULE ENGINE"}
                    </Text>
                  </Pressable>
                </>
              )}
            </View>
          </View>

          {showHeaderInspector ? (
            <View className="flex-row flex-wrap items-center justify-between gap-2 border-t border-[#334155] bg-[#060912]/90 px-4 py-2.5">
              <Text className="font-mono text-xs font-bold text-[#67E8F9]">
                Capture: {(health?.mode ?? "idle").toUpperCase()} · NIC:{" "}
                {sysProfile?.capture_interface ?? "auto/default"} · Models:{" "}
                {health?.models_loaded ? "RF + 1D-CNN + IsoForest Ready" : "Checking"}
              </Text>
              <Pressable
                onPress={() => {
                  void healthQuery.refetch();
                  void metricsQuery.refetch();
                  void systemProfileQuery.refetch();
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

          {/* Live Telemetry Summary & Capture NIC Switcher */}
          <View className="gap-2.5 border-t border-[#1E293B] bg-[#050811]/85 px-4 py-3">
            <View className="flex-row flex-wrap items-center justify-between gap-2">
              <View className="flex-row flex-wrap items-center gap-3">
                <Text className="font-mono text-xs font-bold text-[#67E8F9]">
                  NIC: {sysProfile?.capture_interface ?? "auto/default"}
                </Text>
                <Text className="font-mono text-xs text-[#CBD5E1]">
                  {liveCounters
                    ? `${liveCounters.packets_per_sec.toFixed(1)} pkt/s · ${(
                        liveCounters.bytes_per_sec / 1024
                      ).toFixed(1)} KB/s · ${liveCounters.active_flows} active flows`
                    : "Polling live counters..."}
                </Text>
                {liveCounters ? (
                  <Text className="font-mono text-xs font-semibold text-[#6EE7B7]">
                    Avg Conf: {formatPercent(liveCounters.avg_confidence)}
                  </Text>
                ) : null}
              </View>

              {!isReadOnly && (sysProfile?.available_interfaces?.length ?? 0) > 0 ? (
                <Pressable
                  onPress={() => void handleSwitchInterface()}
                  disabled={isSwitchingInterface}
                  accessibilityRole="button"
                  accessibilityLabel="Switch live capture NIC interface"
                  className="rounded-lg border border-[#06B6D4]/60 bg-[#06B6D4]/20 px-3 py-1"
                  style={{ opacity: isSwitchingInterface ? 0.6 : 1 }}
                >
                  <Text className="text-xs font-bold text-[#67E8F9]">
                    {isSwitchingInterface ? "Switching NIC..." : "Switch Live NIC"}
                  </Text>
                </Pressable>
              ) : null}
            </View>

            {!isReadOnly && (sysProfile?.available_interfaces?.length ?? 0) > 0 ? (
              <View className="flex-row flex-wrap items-center gap-1.5">
                {sysProfile?.available_interfaces?.slice(0, 8).map((iface) => {
                  const currentCap = sysProfile.capture_interface.startsWith("auto/all")
                    ? "all"
                    : sysProfile.capture_interface;
                  const activeSelection = (selectedInterface || currentCap) === iface.name;
                  return (
                    <Pressable
                      key={iface.name}
                      onPress={() => setSelectedInterface(iface.name)}
                      accessibilityRole="button"
                      className="rounded-lg border px-2.5 py-1"
                      style={{
                        backgroundColor: activeSelection
                          ? "rgba(6, 182, 212, 0.20)"
                          : SOC_COLORS.bgNested,
                        borderColor: activeSelection
                          ? "#22D3EE"
                          : SOC_COLORS.borderSubtle,
                      }}
                    >
                      <Text
                        className="font-mono text-[11px] font-bold"
                        style={{ color: activeSelection ? "#67E8F9" : "#CBD5E1" }}
                      >
                        {iface.name === "all"
                          ? "All Active (Wi-Fi + Ethernet + Hotspot)"
                          : `${iface.name}${iface.ip ? ` (${iface.ip})` : ""}`}
                      </Text>
                    </Pressable>
                  );
                })}
              </View>
            ) : null}

            {interfaceMessage ? (
              <Text className="font-mono text-xs text-[#FCD34D]">
                {interfaceMessage}
              </Text>
            ) : null}
          </View>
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
                Step-by-Step Protection Flow (Tap Any Step to Learn More)
              </Text>
            </View>
            <Text className="text-xs text-[#9CA3AF]">
              Checks every 1s · 10s traffic memory · Smooth live updates
            </Text>
          </View>

          <TopologyDiagram selectedId={activeStage.id} onSelect={setSelectedId} />

          <View className={`mt-3.5 ${isWide ? "flex-row items-stretch gap-2" : "gap-2"}`}>
            {PIPELINE_STAGES.map((stage, idx) => {
              const selected = stage.id === activeStage.id;
              const Icon = stage.icon;
              const stageMetric = !liveCounters
                ? null
                : stage.id === "capture"
                  ? `Q ${liveCounters.scapy_queue_len}/${pipelineCaps?.scapy_queue_max ?? 2000}`
                  : stage.id === "features"
                    ? `${liveCounters.flow_window_len}/${pipelineCaps?.flow_deque_max ?? 4000} ev`
                    : stage.id === "detection"
                      ? `${liveCounters.rule_tracked_events} tracked`
                      : stage.id === "correlator"
                        ? `${liveCounters.dedup_cache_len} dedup`
                        : `${formatCompactNumber(liveCounters.total_alerts)} alerts`;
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
                    {stageMetric ? (
                      <Text
                        className="mt-2 font-mono text-[11px] font-bold"
                        style={{ color: stage.accent }}
                      >
                        {stageMetric}
                      </Text>
                    ) : null}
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

        {/* Dual-Track Detection Engine Blueprint + Ensemble Gate */}
        <View className={isWide ? "flex-row gap-3.5" : "gap-3.5"}>
          {/* Dual-Track Architecture Specification Panel */}
          <View
            className="soc-glass rounded-2xl border p-4"
            style={{
              flex: isWide ? 1 : undefined,
              ...SURFACE_CARD_STYLE,
            }}
          >
            <View className="flex-row items-center justify-between gap-2">
              <View className="flex-row items-center gap-2">
                <Layers size={18} color="#22D3EE" />
                <Text className="text-[15px] font-bold text-[#F8FAFC]">
                  Two-Layer Threat Detection
                </Text>
              </View>
              <Text className="font-mono text-[11px] font-bold text-[#94A3B8]">
                RULES + AI TOGETHER
              </Text>
            </View>

            <View className="mt-3 flex-row flex-wrap gap-1.5">
              {([
                { id: "rules", label: "Security Rules", color: "#FCD34D" },
                { id: "neural", label: "AI Models", color: "#6EE7B7" },
                { id: "fusion", label: "Combined Decision", color: "#67E8F9" },
              ] as const).map((tab) => {
                const selected = dualTrackTab === tab.id;
                return (
                  <Pressable
                    key={tab.id}
                    onPress={() => setDualTrackTab(tab.id)}
                    accessibilityRole="button"
                    accessibilityState={{ selected }}
                    className="rounded-lg border px-2.5 py-1"
                    style={{
                      backgroundColor: selected ? "#0F172A" : "#070B14",
                      borderColor: selected ? tab.color : SOC_COLORS.borderSubtle,
                    }}
                  >
                    <Text
                      className="text-[11px] font-bold uppercase tracking-wider"
                      style={{ color: selected ? tab.color : "#94A3B8" }}
                    >
                      {tab.label}
                    </Text>
                  </Pressable>
                );
              })}
            </View>

            <View
              style={SURFACE_NESTED_STYLE}
              className="mt-3 rounded-xl border p-3.5"
            >
              <Text className="text-[14px] font-bold text-[#F8FAFC]">
                {dualTrackTab === "rules"
                  ? "Layer 1 · Fast Security Rules"
                  : dualTrackTab === "neural"
                  ? "Layer 2 · 4 AI Security Models"
                  : "Final Step · Combine Both & Alert"}
              </Text>
              <Text className="mt-1.5 text-[13px] leading-5 text-[#CBD5E1]">
                {dualTrackTab === "rules"
                  ? "Instantly spots obvious attacks like connection floods (within 5s), port scanning (within 10s), and ping sweeps in less than a millisecond."
                  : dualTrackTab === "neural"
                  ? "Checks 45 traffic measurements at once using Random Forest (type of attack), Deep Learning (pattern matching), and Unusual Behavior detection."
                  : "Runs both Security Rules and AI Models on every connection, waits 2.5s between duplicate warnings from the same device, and saves alerts to your history."}
              </Text>
            </View>

            <View className="mt-3 flex-row flex-wrap gap-2">
              <View
                style={SURFACE_NESTED_STYLE}
                className="min-w-[130px] flex-1 rounded-xl border p-3"
              >
                <Text className="font-mono text-[10px] font-bold uppercase text-[#94A3B8]">
                  Window Horizon
                </Text>
                <Text className="mt-1 font-mono text-sm font-bold text-[#67E8F9]">
                  5s SYN · 10s Flow
                </Text>
              </View>
              <View
                style={SURFACE_NESTED_STYLE}
                className="min-w-[130px] flex-1 rounded-xl border p-3"
              >
                <Text className="font-mono text-[10px] font-bold uppercase text-[#94A3B8]">
                  Alert Cooldown
                </Text>
                <Text className="mt-1 font-mono text-sm font-bold text-[#6EE7B7]">
                  2.5s Dedup Gate
                </Text>
              </View>
              <View
                style={SURFACE_NESTED_STYLE}
                className="min-w-[130px] flex-1 rounded-xl border p-3"
              >
                <Text className="font-mono text-[10px] font-bold uppercase text-[#94A3B8]">
                  Holdout AUC
                </Text>
                <Text className="mt-1 font-mono text-sm font-bold text-[#FCD34D]">
                  {metrics?.holdout_cnn_auc
                    ? formatPercent(metrics.holdout_cnn_auc)
                    : "Active"}
                </Text>
              </View>
            </View>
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
                  How AI Decides Safe vs Threat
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
                Combined Threat Score = 40% Random Forest + 60% Deep Learning
              </Text>
              <Text className="text-[13px] leading-5 text-[#F8FAFC]">
                • Triggers an alert if the Attack Type model is 50%+ sure, Combined Score is 55%+, or both Deep Learning (65%+) and Unusual Behavior (55%+) agree.
              </Text>
              <Text className="text-[13px] leading-5 text-[#E2E8F0]">
                • Unusual Behavior turns raw distance from normal traffic into a 0%–100% risk score.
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
                    {metrics.holdout_isolation_forest_auc
                      ? ` (Holdout ${formatPercent(metrics.holdout_isolation_forest_auc)})`
                      : ""}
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
                    Built-in Security Rule Limits
                  </Text>
                </View>
                <Text className="text-xs font-semibold text-[#CBD5E1]">
                  Tap any rule to view details
                </Text>
              </View>
              {activeRules.map((item) => {
                const isOpen = selectedRule === item.rule;
                const ruleColor = RULE_COLOR_MAP[item.rule] ?? "#67E8F9";
                const windowLabel = item.window_sec > 0 ? `${item.window_sec}s` : "Per-pkt";
                return (
                  <View
                    key={item.rule}
                    className="rounded-xl border px-3.5 py-2.5"
                    style={{
                      backgroundColor: isOpen
                        ? SOC_COLORS.bgSurfaceHover
                        : SOC_COLORS.bgNested,
                      borderColor: isOpen ? ruleColor : SOC_COLORS.borderSubtle,
                    }}
                  >
                    <Pressable
                      onPress={() => setSelectedRule(isOpen ? null : item.rule)}
                      accessibilityRole="button"
                      accessibilityState={{ expanded: isOpen }}
                    >
                      <View className="flex-row items-center justify-between gap-2">
                        <Text
                          className="text-[13px] font-extrabold tracking-wide"
                          style={{ color: ruleColor }}
                        >
                          {item.rule} · {item.severity}
                        </Text>
                        <View className="flex-row items-center gap-2">
                          <Text className="font-mono text-[11px] font-bold text-[#6EE7B7]">
                            {item.hits} hits
                          </Text>
                          <Text className="text-xs font-semibold text-[#CBD5E1]">
                            {item.family} ({windowLabel})
                          </Text>
                        </View>
                      </View>
                      <Text className="mt-1 text-xs leading-5 text-[#E2E8F0]">
                        {item.description}
                      </Text>
                    </Pressable>
                    {isOpen ? (
                      <View className="mt-2 gap-2 border-t border-[#334155] pt-2">
                        <Text className="font-mono text-xs text-[#67E8F9]">
                          Evaluated in backend/detection/rules.py · Deduplicated per (src_ip, family, rule) over 2.5s cooldown.
                        </Text>
                        {item.threshold_key && item.threshold !== null ? (
                          <View className="flex-row flex-wrap items-center gap-2">
                            <Text className="font-mono text-[11px] text-[#CBD5E1]">
                              Threshold:
                            </Text>
                            <TextInput
                              value={
                                thresholdDrafts[item.rule] ?? String(item.threshold)
                              }
                              onChangeText={(txt) =>
                                setThresholdDrafts((prev) => ({
                                  ...prev,
                                  [item.rule]: txt,
                                }))
                              }
                              keyboardType="numeric"
                              editable={!isReadOnly}
                              className="w-20 rounded-lg border border-[#334155] bg-[#040812] px-2.5 py-1 font-mono text-xs text-[#F8FAFC]"
                            />
                            <Pressable
                              onPress={() =>
                                void handleSaveRuleThreshold(
                                  item.rule,
                                  item.threshold_key!
                                )
                              }
                              accessibilityRole="button"
                              className="rounded-lg border border-[#10B981]/60 bg-[#10B981]/20 px-2.5 py-1"
                            >
                              <Text className="text-[11px] font-bold text-[#6EE7B7]">
                                {isReadOnly ? "Admin Sign In" : "Apply"}
                              </Text>
                            </Pressable>
                          </View>
                        ) : null}
                      </View>
                    ) : null}
                  </View>
                );
              })}
              {ruleTuningMessage ? (
                <Text className="font-mono text-xs text-[#67E8F9]">
                  {ruleTuningMessage}
                </Text>
              ) : null}
            </View>
          </LinearGradient>
        </View>

        {/* Model Confusion Matrix, Training Curves & Dataset Catalog */}
        <ArchitectureModelDiagnostics metrics={metrics} isFocused={isFocused} />

        {/* Allowlist False-Positive Suppression Manager */}
        <ArchitectureRuleAndAllowlistPanel
          isFocused={isFocused}
          isReadOnly={isReadOnly}
          onRequestLogin={openLoginModal}
        />

        {/* Admin Custom Dataset Upload & Hot-Reload Retraining */}
        <LinearGradient
          colors={["rgba(11, 16, 29, 0.95)", "rgba(7, 11, 20, 0.98)"]}
          style={{
            borderColor: SOC_COLORS.borderSubtle,
            borderTopColor: SOC_COLORS.borderSpecularTop,
          }}
          className="rounded-2xl border p-4"
        >
          <View className="flex-row flex-wrap items-center justify-between gap-2.5">
            <View className="flex-row items-center gap-2">
              <Database size={18} color="#6EE7B7" />
              <Text className="text-[15px] font-bold text-[#F8FAFC]">
                Upload New Data &amp; Retrain AI
              </Text>
            </View>
            <Text className="font-mono text-xs font-bold uppercase text-[#67E8F9]">
              Status: {retrainState?.state ?? "idle"}
              {retrainState?.stage ? ` · ${retrainState.stage}` : ""}
              {retrainState?.elapsed_sec ? ` (${retrainState.elapsed_sec.toFixed(1)}s)` : ""}
              {retrainState?.state === "running" && retrainState?.eta_sec != null
                ? ` · ETA ~${Math.round(retrainState.eta_sec)}s`
                : ""}
            </Text>
          </View>

          <Text className="mt-1.5 text-xs leading-5 text-[#CBD5E1]">
            Upload your own CSV or TXT traffic dataset (NSL-KDD, UNSW-NB15, or CIC formats) and
            retrain all AI models in the background without restarting or interrupting monitoring.
          </Text>

          {retrainState?.state === "running" ? (
            <View style={SURFACE_NESTED_STYLE} className="mt-3 rounded-xl border p-3">
              <View className="flex-row flex-wrap items-center justify-between gap-2">
                <Text className="font-mono text-xs font-bold text-[#6EE7B7]">
                  {retrainState.stage ?? "Running"} ({Math.round(retrainState.progress_pct ?? 0)}%)
                </Text>
                <Text className="font-mono text-xs text-[#CBD5E1]">
                  Elapsed {retrainState.elapsed_sec.toFixed(1)}s
                  {retrainState.eta_sec != null
                    ? ` · ETA ~${Math.max(1, Math.round(retrainState.eta_sec))}s`
                    : " · Estimating ETA..."}
                </Text>
              </View>
              <View className="mt-2 h-2 w-full overflow-hidden rounded-full bg-[#0F172A]">
                <View
                  className="h-full rounded-full bg-[#10B981]"
                  style={{
                    width: `${Math.min(100, Math.max(4, retrainState.progress_pct ?? 4))}%`,
                  }}
                />
              </View>
            </View>
          ) : null}

          <View className="mt-3 flex-row flex-wrap items-center gap-2">
            {[
              {
                fast: true,
                label: "Fast Retrain (6 ep / 25k sample)",
              },
              {
                fast: false,
                label: "Full Retrain (14 ep / full set)",
              },
            ].map((opt) => {
              const selected = fastRetrainMode === opt.fast;
              return (
                <Pressable
                  key={String(opt.fast)}
                  onPress={() => setFastRetrainMode(opt.fast)}
                  disabled={isRetrainSubmitting || retrainState?.state === "running"}
                  accessibilityRole="button"
                  className="rounded-lg border px-2.5 py-1.5"
                  style={{
                    backgroundColor: selected
                      ? "rgba(16, 185, 129, 0.18)"
                      : SOC_COLORS.bgNested,
                    borderColor: selected ? "#10B981" : SOC_COLORS.borderSubtle,
                  }}
                >
                  <Text
                    className="font-mono text-[11px] font-bold"
                    style={{ color: selected ? "#6EE7B7" : "#CBD5E1" }}
                  >
                    {opt.label}
                  </Text>
                </Pressable>
              );
            })}
          </View>

          <View className="mt-3 flex-row flex-wrap items-center gap-2.5">
            {Platform.OS === "web" ? (
              <Pressable
                onPress={handlePickAndUploadCsv}
                disabled={isRetrainSubmitting || retrainState?.state === "running"}
                accessibilityRole="button"
                accessibilityLabel="Upload custom CSV dataset"
                style={SURFACE_NESTED_STYLE}
                className="min-h-[38px] flex-row items-center gap-2 rounded-xl border px-3.5 py-1.5"
              >
                <Text className="text-xs font-bold text-[#67E8F9]">
                  {uploadedDataset
                    ? `Ready: ${uploadedDataset.filename} (${uploadedDataset.rows} rows)`
                    : "Choose CSV / TXT File"}
                </Text>
              </Pressable>
            ) : null}

            <Pressable
              onPress={() => void handleStartRetrain()}
              disabled={isRetrainSubmitting || retrainState?.state === "running"}
              accessibilityRole="button"
              accessibilityLabel="Retrain and hot-reload detection models"
              className="min-h-[38px] flex-row items-center gap-2 rounded-xl border border-[#10B981]/60 bg-[#10B981]/20 px-3.5 py-1.5"
              style={{
                opacity:
                  isRetrainSubmitting || retrainState?.state === "running" ? 0.6 : 1,
              }}
            >
              <Text className="text-xs font-bold text-[#6EE7B7]">
                {retrainState?.state === "running"
                  ? "Training & Updating AI..."
                  : isReadOnly
                    ? "Sign In as Admin to Retrain"
                    : "Retrain & Update AI Models"}
              </Text>
            </Pressable>
          </View>

          {retrainMessage || retrainState?.error ? (
            <Text
              className="mt-2.5 text-xs font-medium"
              style={{ color: retrainState?.error ? "#FCA5A5" : "#6EE7B7" }}
            >
              {retrainState?.error || retrainMessage}
            </Text>
          ) : null}
        </LinearGradient>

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
                System Safety Limits &amp; Connections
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
                  `Hard caps protect RAM: Scapy queue (${pipelineCaps?.scapy_queue_max ?? 2000}), flow window (${pipelineCaps?.flow_deque_max ?? 4000} / ${pipelineCaps?.flow_window_sec ?? 10}s), and cooldown dedup (${pipelineCaps?.dedup_cooldown_sec ?? 2.5}s).`,
                detail:
                  "Prevents unbounded RAM growth during high-rate packet bursts or synthetic stress tests.",
                bars: liveCounters
                  ? [
                      {
                        label: "Scapy Packet Queue",
                        value: liveCounters.scapy_queue_len,
                        max: pipelineCaps?.scapy_queue_max ?? 2000,
                      },
                      {
                        label: "Flow Sliding Window",
                        value: liveCounters.flow_window_len,
                        max: pipelineCaps?.flow_deque_max ?? 4000,
                      },
                    ]
                  : [],
              },
              {
                id: "sqlite",
                title: "SQLite + Async Persistence",
                color: "#6EE7B7",
                summary: liveCounters
                  ? `${formatCompactNumber(liveCounters.total_packets)} packets scored · ${formatCompactNumber(liveCounters.total_alerts)} persisted alerts · ${liveCounters.active_flows} active flows in window.`
                  : "Alerts and 1s telemetry snapshots persist via SQLAlchemy + aiosqlite into nids_sentinel.db without blocking live packet scoring.",
                detail:
                  "Parameterized SQLAlchemy ORM queries + escaped LIKE wildcards block SQL injection on alert lookups.",
                bars: liveCounters
                  ? [
                      {
                        label: "Rule Tracked Events",
                        value: liveCounters.rule_tracked_events,
                        max: 2048,
                      },
                      {
                        label: "Active Dedup Keys",
                        value: liveCounters.dedup_cache_len,
                        max: 512,
                      },
                    ]
                  : [],
              },
              {
                id: "transport",
                title: "REST + WebSocket Transport",
                color: "#D8B4FE",
                summary: liveCounters
                  ? `Mode: ${(sysProfile?.capture_mode ?? "idle").toUpperCase()} · ${liveCounters.packets_per_sec.toFixed(1)} pkt/s · Avg Confidence ${formatPercent(liveCounters.avg_confidence)}.`
                  : "/ws/alerts pushes real-time detections; REST serves /api/alerts, /api/stats, /api/metrics, /api/capture/mode, and /api/export/csv.",
                detail:
                  "Origin-restricted CORS, strict Pydantic validation, and bounded WS frames protect all API endpoints.",
                bars: [],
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
                  {card.bars.map((bar) => (
                    <UtilizationBar
                      key={bar.label}
                      label={bar.label}
                      value={bar.value}
                      max={bar.max}
                      color={card.color}
                    />
                  ))}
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

        {/* Centralized Sensor Fleet Health Panel */}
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
              <Radio size={18} color="#6EE7B7" />
              <Text className="text-[15px] font-bold text-[#F8FAFC]">
                Connected Monitoring Sensors
              </Text>
            </View>
            <Text className="font-mono text-xs font-bold text-[#67E8F9]">
              {sensors.length} active {sensors.length === 1 ? "sensor" : "sensors"}
            </Text>
          </View>

          <View className="mt-3 gap-2">
            {sensors.length === 0 ? (
              <View style={SURFACE_NESTED_STYLE} className="rounded-xl border p-3">
                <Text className="text-xs text-[#94A3B8]">
                  Checking connected monitoring sensors...
                </Text>
              </View>
            ) : (
              sensors.map((sensor) => {
                const online = sensor.status === "online";
                return (
                  <View
                    key={sensor.sensor_id}
                    style={SURFACE_NESTED_STYLE}
                    className="flex-row flex-wrap items-center justify-between gap-3 rounded-xl border px-3.5 py-2.5"
                  >
                    <View className="flex-row items-center gap-2.5">
                      <View
                        className="h-2.5 w-2.5 rounded-full"
                        style={{ backgroundColor: online ? "#10B981" : "#F59E0B" }}
                      />
                      <View>
                        <Text className="font-mono text-xs font-bold text-[#F8FAFC]">
                          {sensor.sensor_id} · {sensor.status.toUpperCase()}
                        </Text>
                        <Text className="font-mono text-[11px] text-[#94A3B8]">
                          NIC: {sensor.capture_interface} · Mode: {sensor.capture_mode.toUpperCase()}
                        </Text>
                      </View>
                    </View>

                    <View className="flex-row flex-wrap items-center gap-3">
                      <Text className="font-mono text-xs font-bold text-[#67E8F9]">
                        {formatCompactNumber(sensor.packets_ingested)} pkts
                      </Text>
                      <Text className="font-mono text-xs font-bold text-[#FCD34D]">
                        {formatCompactNumber(sensor.alerts_generated)} alerts
                      </Text>
                      <Text className="font-mono text-[11px] text-[#CBD5E1]">
                        Seen: {sensor.last_seen.slice(11, 19)} UTC
                      </Text>
                    </View>
                  </View>
                );
              })
            )}
          </View>
        </LinearGradient>

        {/* Interactive Live Life of NIDS Pipeline Visualizer */}
        <ArchitectureLiveVisualizer
          isActive={isFocused}
          isReadOnly={isReadOnly}
          onRequestLogin={openLoginModal}
        />
      </ScrollView>
    </SafeAreaView>
  );
}
