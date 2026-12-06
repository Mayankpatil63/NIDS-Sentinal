export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type AttackFamily =
  | "Normal"
  | "DoS"
  | "Probe"
  | "R2L"
  | "U2R"
  | "Anomaly";

export type SimulationScenario =
  | "normal"
  | "syn_flood"
  | "port_scan"
  | "icmp_sweep"
  | "mixed"
  | "stop";

export type CaptureMode = "live" | "idle" | "simulator";

export interface HealthStatus {
  status: string;
  mode: string;
  scenario: string;
  models_loaded: boolean;
  fallback_reason: string | null;
}

export type ConnectionStatus = "connecting" | "connected" | "disconnected";

export interface AlertItem {
  id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  service: string;
  severity: Severity;
  attack_family: AttackFamily | string;
  rule_triggered: string | null;
  ml_prediction: string;
  ml_confidence: number;
  anomaly_score: number;
  cnn_confidence: number;
  source_mode: CaptureMode | string;
  summary: string;
  flow_features: Record<string, string | number>;
}

export interface TrafficStat {
  timestamp: string;
  packets_per_sec: number;
  bytes_per_sec: number;
  total_packets: number;
  active_threats: number;
  flagged_ips: number;
  avg_model_confidence: number;
  capture_mode: CaptureMode | string;
  simulation_scenario: SimulationScenario | string;
  severity_counts: Record<Severity, number>;
  family_counts: Record<string, number>;
}

export interface ModelMetrics {
  binary_accuracy: number;
  multiclass_accuracy: number;
  multiclass_f1: number;
  cnn_accuracy: number;
  isolation_forest_contamination: number;
  isolation_forest_auc?: number;
  feature_count: number;
  train_samples: number;
  test_samples: number;
  external_test_samples?: number;
  dataset_source?: string;
  training_duration_sec?: number;
  holdout_binary_accuracy?: number;
  holdout_multiclass_accuracy?: number;
  holdout_cnn_accuracy?: number;
  holdout_cnn_f1?: number;
  holdout_cnn_auc?: number;
  trained_at: string;
}

export type DatasetCategory = "network" | "host" | "multi_modal";

export interface DatasetEntry {
  name: string;
  category: DatasetCategory;
  attacks: string;
  description: string;
  links: string[];
  status: "ready_to_train" | "no_direct_link" | "trained";
}

export interface DatasetCatalogResponse {
  source: string;
  pulled_at: string;
  total: number;
  active_metrics: ModelMetrics;
  items: DatasetEntry[];
}

export interface TrainingHistoryEntry {
  round: number;
  epoch: number;
  elapsed_sec: number;
  lr: number;
  train_loss: number;
  val_acc: number;
  val_f1: number;
  val_auc: number;
  improved: boolean;
}

export interface ThroughputPoint {
  label: string;
  value: number;
  threats: number;
}

export interface WsSnapshotMessage {
  type: "snapshot";
  alerts?: AlertItem[];
  stats?: TrafficStat | null;
  history?: TrafficStat[];
  data?: {
    alerts?: AlertItem[];
    stats?: TrafficStat | null;
    history?: TrafficStat[];
  };
}

export interface WsAlertMessage {
  type: "alert";
  data?: AlertItem;
  alert?: AlertItem;
}

export interface WsStatsMessage {
  type: "stats";
  data?: TrafficStat;
  stats?: TrafficStat;
}

export type WsIncomingMessage =
  | WsSnapshotMessage
  | WsAlertMessage
  | WsStatsMessage;

export interface SystemProfile {
  hostname: string;
  os_name: string;
  os_release: string;
  architecture: string;
  cpu_cores: number;
  python_version: string;
  local_ip: string;
  capture_interface: string;
  capture_mode: string;
  models_loaded: boolean;
  pipeline_caps: {
    scapy_queue_max: number;
    flow_window_sec: number;
    flow_deque_max: number;
    dedup_cooldown_sec: number;
  };
  live_counters: {
    total_packets: number;
    total_alerts: number;
    packets_per_sec: number;
    bytes_per_sec: number;
    flow_window_len: number;
    active_flows: number;
    scapy_queue_len: number;
    dedup_cache_len: number;
    rule_tracked_events: number;
    avg_confidence: number;
  };
}
