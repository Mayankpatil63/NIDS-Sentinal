'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import { getWsTelemetryUrl } from '@/lib/api';

const NODE_DEFS = [
  { id: 'capture', step: '01', label: 'Packet Capture', sub: 'NIC / Scapy' },
  { id: 'extractor', step: '02', label: 'Flow & Features', sub: '10s NSL-KDD' },
  { id: 'detector', step: '03', label: 'Detection Engine', sub: 'Rules + ML/DL' },
  { id: 'scorer', step: '04', label: 'Risk & Scorer', sub: 'Correlator' },
  { id: 'responder', step: '05', label: 'Response / FW', sub: 'Policy Action' },
];

const MONO_FONT =
  '"JetBrains Mono", "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';

const STATUS_STYLE = {
  PASS: {
    text: '#22D3EE',
    bg: 'rgba(6, 182, 212, 0.14)',
    border: 'rgba(6, 182, 212, 0.45)',
    glow: '#06B6D4',
  },
  WARN: {
    text: '#FBBF24',
    bg: 'rgba(245, 158, 11, 0.15)',
    border: 'rgba(245, 158, 11, 0.50)',
    glow: '#F59E0B',
  },
  BLOCK: {
    text: '#FB7185',
    bg: 'rgba(239, 68, 68, 0.16)',
    border: 'rgba(239, 68, 68, 0.55)',
    glow: '#EF4444',
  },
};

const RIBBON_PALETTE = [
  '#22D3EE',
  '#38BDF8',
  '#818CF8',
  '#2DD4BF',
  '#A7F3D0',
  '#F59E0B',
  '#FB7185',
];

function createInitialNodes() {
  const map = {};
  for (const def of NODE_DEFS) {
    map[def.id] = {
      id: def.id,
      label: def.label,
      subsystem: def.sub,
      throughput: 0,
      queue_depth: 0,
      latency_ms: 0.12,
      status: 'PASS',
      processed: 0,
      last_packet: null,
    };
  }
  return map;
}

function getTelemetryWsUrl() {
  return getWsTelemetryUrl();
}

function particleColorForSeverity(sev) {
  if (sev === 'blocked' || sev === 'BLOCK') return '#EF4444';
  if (sev === 'suspicious' || sev === 'WARN') return '#F59E0B';
  return '#22D3EE';
}

function formatClock(iso) {
  if (!iso) return '--:--:--';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso).slice(11, 23);
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  const ms = String(d.getMilliseconds()).padStart(3, '0');
  return `${hh}:${mm}:${ss}.${ms}`;
}

function buildDemoBurstEvents(scenario) {
  const now = new Date().toISOString();
  const rnd = (min, max) => Math.floor(min + Math.random() * (max - min + 1));
  if (scenario === 'syn_flood') {
    return Array.from({ length: 6 }, (_, i) => ({
      id: `demo-syn-${Date.now()}-${i}`,
      timestamp: now,
      src_ip: '198.51.100.42',
      dst_ip: '10.0.1.10',
      src_port: rnd(1024, 65000),
      dst_port: 80,
      protocol: 'TCP',
      service: 'http',
      flags: 'S',
      length: 60,
      anomaly_score: Number((0.86 + Math.random() * 0.12).toFixed(4)),
      ml_prediction: 'DoS',
      cnn_confidence: 0.96,
      rule_triggered: 'SYN_FLOOD',
      severity: 'blocked',
      action: 'BLOCK',
      latency_ms: Number((0.85 + Math.random() * 0.6).toFixed(2)),
      payload_preview: 'TCP SYN unacknowledged flood burst',
    }));
  }
  if (scenario === 'port_scan') {
    const ports = [21, 22, 80, 443, 3306, 8080];
    return ports.map((port, i) => ({
      id: `demo-scan-${Date.now()}-${i}`,
      timestamp: now,
      src_ip: '203.0.113.77',
      dst_ip: '10.0.1.15',
      src_port: rnd(38000, 61000),
      dst_port: port,
      protocol: 'TCP',
      service: port >= 1024 ? 'private' : 'other',
      flags: i % 2 === 0 ? 'S' : 'R',
      length: 64,
      anomaly_score: Number((0.62 + Math.random() * 0.18).toFixed(4)),
      ml_prediction: 'Probe',
      cnn_confidence: 0.84,
      rule_triggered: i >= 4 ? 'PORT_SCAN' : null,
      severity: i >= 4 ? 'blocked' : 'suspicious',
      action: i >= 4 ? 'BLOCK' : 'WARN',
      latency_ms: Number((0.55 + Math.random() * 0.45).toFixed(2)),
      payload_preview: `SYN probe sweep -> :${port}`,
    }));
  }
  if (scenario === 'sqli') {
    const payloads = [
      "GET /api/users?id=1' UNION SELECT null,password FROM users--",
      "POST /login user=admin' OR '1'='1'--",
      'GET /search?q=1; DROP TABLE sessions;--',
    ];
    return payloads.map((snippet, i) => ({
      id: `demo-sqli-${Date.now()}-${i}`,
      timestamp: now,
      src_ip: '198.51.100.64',
      dst_ip: '10.0.1.10',
      src_port: rnd(42000, 61000),
      dst_port: 443,
      protocol: 'TCP',
      service: 'http',
      flags: 'PA',
      length: rnd(340, 640),
      anomaly_score: Number((0.91 + Math.random() * 0.08).toFixed(4)),
      ml_prediction: 'R2L',
      cnn_confidence: 0.94,
      rule_triggered: 'SQLI_SIGNATURE',
      severity: 'blocked',
      action: 'BLOCK',
      latency_ms: Number((0.95 + Math.random() * 0.5).toFixed(2)),
      payload_preview: snippet,
    }));
  }
  if (scenario === 'brute_force') {
    return Array.from({ length: 6 }, (_, i) => ({
      id: `demo-bf-${Date.now()}-${i}`,
      timestamp: now,
      src_ip: '203.0.113.55',
      dst_ip: '10.0.1.22',
      src_port: rnd(48000, 62000),
      dst_port: i % 2 === 0 ? 22 : 3389,
      protocol: 'TCP',
      service: i % 2 === 0 ? 'ssh' : 'rdp',
      flags: 'REJ',
      length: 112,
      anomaly_score: Number((0.78 + Math.random() * 0.16).toFixed(4)),
      ml_prediction: 'R2L',
      cnn_confidence: 0.91,
      rule_triggered: i >= 3 ? 'BRUTE_FORCE' : null,
      severity: i >= 3 ? 'blocked' : 'suspicious',
      action: i >= 3 ? 'BLOCK' : 'WARN',
      latency_ms: Number((0.68 + Math.random() * 0.4).toFixed(2)),
      payload_preview: 'Repeated auth failure / rejected SSH login burst',
    }));
  }
  return Array.from({ length: 4 }, (_, i) => ({
    id: `demo-norm-${Date.now()}-${i}`,
    timestamp: now,
    src_ip: `10.0.2.${rnd(12, 48)}`,
    dst_ip: `10.0.1.${rnd(10, 14)}`,
    src_port: rnd(44000, 62000),
    dst_port: i % 2 === 0 ? 443 : 53,
    protocol: i % 2 === 0 ? 'TCP' : 'UDP',
    service: i % 2 === 0 ? 'http' : 'dns',
    flags: 'SF',
    length: rnd(96, 620),
    anomaly_score: Number((0.04 + Math.random() * 0.14).toFixed(4)),
    ml_prediction: 'Normal',
    cnn_confidence: 0.03,
    rule_triggered: null,
    severity: 'normal',
    action: 'PASS',
    latency_ms: Number((0.22 + Math.random() * 0.25).toFixed(2)),
    payload_preview: '',
  }));
}

// Deterministic pseudo-random helper for stable generative geometry
function seededUnit(i, salt = 1) {
  const x = Math.sin(i * 12.9898 + salt * 78.233) * 43758.5453;
  return x - Math.floor(x);
}

const ALLOWED_BURST_SCENARIOS = new Set([
  'normal',
  'port_scan',
  'syn_flood',
  'sqli',
  'brute_force',
]);

const SCENARIO_BUTTONS = [
  { id: 'normal', label: 'Normal Traffic', color: '#22D3EE', bg: 'rgba(6,182,212,0.1)', border: '#155E75' },
  { id: 'port_scan', label: 'Port Scan', color: '#FBBF24', bg: 'rgba(245,158,11,0.1)', border: '#78350F' },
  { id: 'syn_flood', label: 'SYN Flood', color: '#FB7185', bg: 'rgba(239,68,68,0.12)', border: '#7F1D1D' },
  { id: 'sqli', label: 'SQLi Burst', color: '#FB7185', bg: 'rgba(239,68,68,0.12)', border: '#7F1D1D' },
  { id: 'brute_force', label: 'Brute Force', color: '#FB923C', bg: 'rgba(249,115,22,0.12)', border: '#9A3412' },
];

const ArchitectureLiveVisualizer = ({
  isActive = true,
  isReadOnly = false,
  onRequestLogin = null,
}) => {
  const [streamMode, setStreamMode] = useState('live');
  const [wsState, setWsState] = useState('connecting');
  const [nodes, setNodes] = useState(createInitialNodes);
  const [selectedNodeId, setSelectedNodeId] = useState(null);
  const [eventLog, setEventLog] = useState([]);
  const [sparkPoints, setSparkPoints] = useState([]);
  const [lastScenario, setLastScenario] = useState('idle');
  const [liveInjectStatus, setLiveInjectStatus] = useState(null);

  const stageRef = useRef(null);
  const canvasRef = useRef(null);
  const sparkCanvasRef = useRef(null);
  const wsRef = useRef(null);
  const particlesRef = useRef([]);
  const ripplesRef = useRef([]);
  const severityHeatRef = useRef({ warn: 0, block: 0, anomaly: 0.12 });
  const sparkDataRef = useRef([]);

  const spawnPacketParticles = events => {
    const list = events && events.length ? events : [{ severity: 'normal', latency_ms: 0.3 }];
    const particles = particlesRef.current;
    list.slice(0, 12).forEach((ev, idx) => {
      const color = particleColorForSeverity(ev.severity || ev.action);
      const isAlert = ev.severity === 'blocked' || ev.action === 'BLOCK';
      const isWarn = ev.severity === 'suspicious' || ev.action === 'WARN';
      const latFactor = Math.max(0.65, Math.min(1.4, 1.15 - Number(ev.latency_ms || 0) * 0.08));
      const baseSpeed = isAlert ? 0.42 : isWarn ? 0.33 : 0.24;
      const laneIndex = idx % 4;
      const twigIndex = Math.floor(Math.random() * 6);
      const ribbonIndex = (idx * 7 + twigIndex * 3) % 28;
      particles.push({
        t: -(idx * 0.045),
        speed: baseSpeed * latFactor,
        color,
        radius: isAlert ? 4.8 : isWarn ? 4.0 : 3.2,
        blocked: isAlert,
        laneIndex,
        twigIndex,
        ribbonIndex,
        trail: [],
      });
    });
    if (particles.length > 110) {
      particles.splice(0, particles.length - 110);
    }

    const hasBlock = list.some(e => e.severity === 'blocked' || e.action === 'BLOCK');
    const hasWarn = list.some(e => e.severity === 'suspicious' || e.action === 'WARN');
    const peakAnom = Math.max(...list.map(e => Number(e.anomaly_score || 0)), 0.08);
    severityHeatRef.current = {
      block: hasBlock ? 1.0 : severityHeatRef.current.block * 0.85,
      warn: hasWarn ? 1.0 : severityHeatRef.current.warn * 0.85,
      anomaly: Math.max(peakAnom, severityHeatRef.current.anomaly * 0.8),
    };
  };

  const switchStreamMode = nextMode => {
    if (nextMode === streamMode) return;
    sparkDataRef.current = [];
    setSparkPoints([]);
    setEventLog([]);
    setNodes(createInitialNodes());
    setLastScenario(nextMode === 'demo' ? 'normal' : 'live_host');
    setStreamMode(nextMode);
  };

  const applyTelemetryPayload = payload => {
    if (!payload) return;
    if (payload.nodes) {
      setNodes(prev => {
        const next = { ...prev };
        for (const def of NODE_DEFS) {
          if (payload.nodes[def.id]) {
            next[def.id] = { ...prev[def.id], ...payload.nodes[def.id] };
          }
        }
        return next;
      });
    }
    const rawEvents = Array.isArray(payload.events) ? payload.events : [];
    const events =
      streamMode === 'live'
        ? rawEvents.filter(ev => !String(ev?.id || '').startsWith('demo-'))
        : rawEvents;
    if (events.length > 0) {
      setEventLog(prev => [...events.slice().reverse(), ...prev].slice(0, 60));
      spawnPacketParticles(events);
    } else if ((payload.throughput_pps || 0) > 0) {
      spawnPacketParticles([{ severity: 'normal', latency_ms: 0.25 }]);
    }

    const anom = Number(payload.anomaly_score ?? 0);
    const pps = Number(payload.throughput_pps ?? 0);
    const point = { anomaly: anom, pps };
    sparkDataRef.current = [...sparkDataRef.current, point].slice(-48);
    setSparkPoints(sparkDataRef.current);
    if (streamMode === 'demo' && payload.scenario) {
      setLastScenario(payload.scenario);
    } else if (streamMode === 'live') {
      setLastScenario('live_host');
    }
  };

  // Live WebSocket subscription (/ws/telemetry)
  useEffect(() => {
    if (!isActive || streamMode !== 'live') {
      if (wsRef.current) {
        try {
          wsRef.current.close();
        } catch {
          // ignore
        }
        wsRef.current = null;
      }
      if (streamMode !== 'live') setWsState('demo');
      return undefined;
    }

    let closedByEffect = false;
    let reconnectTimer = null;

    const connect = () => {
      if (closedByEffect) return;
      setWsState('connecting');
      let ws;
      try {
        ws = new WebSocket(getTelemetryWsUrl());
      } catch {
        setWsState('disconnected');
        reconnectTimer = setTimeout(connect, 2500);
        return;
      }
      wsRef.current = ws;

      ws.onopen = () => {
        if (wsRef.current !== ws) return;
        setWsState('connected');
      };

      ws.onmessage = evt => {
        if (wsRef.current !== ws || typeof evt.data !== 'string' || evt.data.length > 65536) return;
        try {
          const msg = JSON.parse(evt.data);
          if (msg && typeof msg === 'object' && msg.type === 'telemetry_error') {
            setLiveInjectStatus(String(msg.detail || 'Telemetry command rejected.'));
            return;
          }
          if (msg && typeof msg === 'object' && (msg.type === 'telemetry_snapshot' || msg.type === 'telemetry_tick')) {
            applyTelemetryPayload(msg);
          }
        } catch {
          // ignore
        }
      };

      ws.onerror = () => {
        if (wsRef.current !== ws) return;
        setWsState('disconnected');
      };

      ws.onclose = () => {
        if (wsRef.current === ws) wsRef.current = null;
        if (!closedByEffect) {
          setWsState('disconnected');
          reconnectTimer = setTimeout(connect, 2500);
        }
      };
    };

    connect();
    return () => {
      closedByEffect = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (wsRef.current) {
        try {
          wsRef.current.close();
        } catch {
          // ignore
        }
        wsRef.current = null;
      }
    };
  }, [isActive, streamMode]);

  // Demo Mode periodic traffic loop
  useEffect(() => {
    if (!isActive || streamMode !== 'demo') return undefined;
    const runDemoTick = (scenario = 'normal') => {
      const events = buildDemoBurstEvents(scenario);
      const peak = Math.max(...events.map(e => e.anomaly_score), 0);
      const hasBlock = events.some(e => e.action === 'BLOCK');
      const hasWarn = events.some(e => e.action === 'WARN');
      const badge = hasBlock ? 'BLOCK' : hasWarn ? 'WARN' : 'PASS';
      const last = events[events.length - 1];
      const pps =
        scenario === 'normal'
          ? 18 + Math.round(Math.random() * 14)
          : 48 + Math.round(Math.random() * 42);
      setNodes(prev => {
        const next = { ...prev };
        NODE_DEFS.forEach((def, idx) => {
          const prevNode = prev[def.id];
          next[def.id] = {
            ...prevNode,
            throughput: pps,
            queue_depth: idx < 2 ? Math.round(pps * 0.4) : hasBlock ? 6 : 1,
            latency_ms: Number((0.16 + idx * 0.14 + Math.random() * 0.25).toFixed(2)),
            status: idx >= 2 ? badge : 'PASS',
            processed: prevNode.processed + events.length,
            last_packet: last,
          };
        });
        return next;
      });
      applyTelemetryPayload({
        scenario,
        anomaly_score: peak,
        throughput_pps: pps,
        events,
      });
    };

    runDemoTick('normal');
    const id = setInterval(() => runDemoTick('normal'), 1300);
    return () => clearInterval(id);
  }, [isActive, streamMode]);

  const handleInjectBurst = scenario => {
    if (!ALLOWED_BURST_SCENARIOS.has(scenario)) return;
    if (streamMode === 'live') {
      if (isReadOnly) {
        if (onRequestLogin) onRequestLogin();
        return;
      }
      const ws = wsRef.current;
      if (!ws || ws.readyState !== WebSocket.OPEN) {
        setLiveInjectStatus('WebSocket disconnected; waiting for /ws/telemetry...');
        return;
      }
      setLastScenario(scenario);
      setLiveInjectStatus(`Injected live ${scenario} burst into /ws/telemetry`);
      ws.send(JSON.stringify({ action: 'inject', scenario }));
      return;
    }
    if (streamMode !== 'demo') return;
    setLastScenario(scenario);
    const events = buildDemoBurstEvents(scenario);
    const peak = Math.max(...events.map(e => e.anomaly_score), 0);
    const hasBlock = events.some(e => e.action === 'BLOCK');
    const hasWarn = events.some(e => e.action === 'WARN');
    const badge = hasBlock ? 'BLOCK' : hasWarn ? 'WARN' : 'PASS';
    const last = events[events.length - 1];
    const pps =
      scenario === 'syn_flood'
        ? 185
        : scenario === 'port_scan'
          ? 92
          : scenario === 'brute_force'
            ? 64
            : scenario === 'sqli'
              ? 44
              : 24;
    setNodes(prev => {
      const next = { ...prev };
      NODE_DEFS.forEach((def, idx) => {
        const prevNode = prev[def.id];
        next[def.id] = {
          ...prevNode,
          throughput: pps,
          queue_depth: scenario === 'syn_flood' ? 48 : idx === 2 ? events.length : 2,
          latency_ms: Number((0.2 + idx * 0.18 + (hasBlock ? 0.45 : 0.08)).toFixed(2)),
          status: idx >= 2 ? badge : 'PASS',
          processed: prevNode.processed + events.length,
          last_packet: last,
        };
      });
      return next;
    });
    applyTelemetryPayload({
      scenario,
      anomaly_score: peak,
      throughput_pps: pps,
      events,
    });
  };

  // 60FPS Horizontal Generative Dendrite + Feature Spectrum + Alluvial Ribbon Canvas
  useEffect(() => {
    if (!isActive) return undefined;
    const container = stageRef.current;
    const canvas = canvasRef.current;
    if (!container || !canvas) return undefined;
    const ctx = canvas.getContext('2d');
    if (!ctx) return undefined;

    let raf = 0;
    let lastTime = performance.now();
    let width = container.clientWidth || 960;
    let height = container.clientHeight || 300;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);

    const syncSize = () => {
      width = Math.max(320, container.clientWidth || 960);
      height = Math.max(250, container.clientHeight || 300);
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
    };

    const ro = new ResizeObserver(syncSize);
    ro.observe(container);
    syncSize();

    const evalBezier = (p0, p1, p2, p3, u) => {
      const m = 1 - u;
      return {
        x: m * m * m * p0.x + 3 * m * m * u * p1.x + 3 * m * u * u * p2.x + u * u * u * p3.x,
        y: m * m * m * p0.y + 3 * m * m * u * p1.y + 3 * m * u * u * p2.y + u * u * u * p3.y,
      };
    };

    // Horizontal coordinate zones mapping directly to our 5 NIDS nodes:
    // Zone 1 (0.04 -> 0.24): Organic floating packet orbs + botanical dendrites into 4 collector stems
    // Zone 2 (0.24 -> 0.44): 4 focused protocol collector trunks feeding Stage 2
    // Zone 3 (0.46 -> 0.49): Vertical 45-Feature Spectrum Barcode Gate
    // Zone 4 (0.50 -> 0.85): Sweeping crossed alluvial neural ribbons (Detection -> Scorer)
    // Zone 5 (0.85 -> 0.96): Focused Risk/Firewall outcome terminals & policy ripples

    const laneColors = ['#F59E0B', '#22D3EE', '#EF4444', '#A3E635'];
    const stemYs = [0.22, 0.41, 0.60, 0.79];

    // Precompute ambient left-side cloud orbs
    const cloudOrbs = Array.from({ length: 44 }, (_, i) => ({
      rx: 0.02 + seededUnit(i, 1) * 0.14,
      ry: 0.10 + seededUnit(i, 2) * 0.80,
      r: 2.2 + seededUnit(i, 3) * 6.5,
      alpha: 0.25 + seededUnit(i, 4) * 0.65,
      phase: seededUnit(i, 5) * Math.PI * 2,
      speed: 0.4 + seededUnit(i, 6) * 0.9,
      colorIdx: i % 5,
    }));

    const orbColors = ['#E2E8F0', '#38BDF8', '#F59E0B', '#22D3EE', '#94A3B8'];

    // Helper returning exact path curve for any particle phase t in [0, 1]
    const sampleParticlePath = (p, w, h, nowSec) => {
      const yStem = h * stemYs[p.laneIndex % 4];
      const twigOffset = ((p.twigIndex - 2.5) / 2.5) * h * 0.11;
      const startPt = { x: w * 0.045, y: Math.max(h * 0.08, Math.min(h * 0.92, yStem + twigOffset)) };
      const mergePt = { x: w * 0.21, y: yStem };
      const barPt = { x: w * 0.46, y: yStem };
      const ribbonStart = { x: w * 0.50, y: h * (0.14 + (p.ribbonIndex / 28) * 0.72) };
      const targetLane = p.blocked ? 2 : (p.ribbonIndex * 5 + p.laneIndex) % 4;
      const targetStemY = h * (0.18 + targetLane * 0.21 + Math.sin(p.ribbonIndex) * 0.03);
      const scorerPt = { x: w * 0.84, y: targetStemY };
      const fwPt = { x: w * 0.945, y: targetStemY };

      if (p.t < 0.22) {
        // Segment 1: Packet cloud dendrite curve into protocol stem
        const u = p.t / 0.22;
        return evalBezier(
          startPt,
          { x: w * 0.13, y: startPt.y },
          { x: w * 0.14, y: mergePt.y },
          mergePt,
          u
        );
      }
      if (p.t < 0.44) {
        // Segment 2: Focused horizontal stem into Feature Spectrum Gate
        const u = (p.t - 0.22) / 0.22;
        return {
          x: mergePt.x + (barPt.x - mergePt.x) * u,
          y: yStem + Math.sin(u * Math.PI * 2 + nowSec * 2) * 1.2,
        };
      }
      if (p.t < 0.86) {
        // Segment 3: Crossing alluvial neural ribbon across Detection -> Scorer
        const u = (p.t - 0.44) / 0.42;
        const bend = Math.sin(p.ribbonIndex * 1.37) * h * 0.14;
        return evalBezier(
          ribbonStart,
          { x: w * 0.62, y: ribbonStart.y + bend },
          { x: w * 0.72, y: scorerPt.y - bend },
          scorerPt,
          u
        );
      }
      // Segment 4: Final Risk Scorer -> Response / Firewall terminal
      const u = (p.t - 0.86) / 0.14;
      return {
        x: scorerPt.x + (fwPt.x - scorerPt.x) * u,
        y: targetStemY,
      };
    };

    const render = now => {
      const dt = Math.min(0.05, Math.max(0.001, (now - lastTime) / 1000));
      const nowSec = now * 0.001;
      lastTime = now;

      // Gradually decay severity heat back toward calm baseline
      severityHeatRef.current.block *= Math.pow(0.5, dt * 0.45);
      severityHeatRef.current.warn *= Math.pow(0.5, dt * 0.45);
      const heat = severityHeatRef.current;

      ctx.save();
      ctx.scale(dpr, dpr);

      // 1. Deep dark obsidian canvas
      ctx.fillStyle = '#07090D';
      ctx.fillRect(0, 0, width, height);

      // Subtle architectural grid + stage vertical hairlines
      ctx.strokeStyle = '#0F1520';
      ctx.lineWidth = 1;
      ctx.beginPath();
      for (let gx = 0; gx < width; gx += 32) {
        ctx.moveTo(gx + 0.5, 0);
        ctx.lineTo(gx + 0.5, height);
      }
      for (let gy = 0; gy < height; gy += 32) {
        ctx.moveTo(0, gy + 0.5);
        ctx.lineTo(width, gy + 0.5);
      }
      ctx.stroke();

      // Subtle top stage guide labels inside canvas
      const zones = [
        { x: 0.09, title: 'CAPTURE' },
        { x: 0.33, title: 'FLOW EXTRACT' },
        { x: 0.475, title: '45-D SPECTRUM' },
        { x: 0.68, title: 'HYBRID ML / DL CROSSING' },
        { x: 0.90, title: 'FW / ACTION' },
      ];
      ctx.font = `700 9.5px ${MONO_FONT}`;
      ctx.textAlign = 'center';
      zones.forEach(z => {
        ctx.fillStyle = 'rgba(148, 163, 184, 0.36)';
        ctx.fillText(z.title, width * z.x, 16);
      });

      // 2. Left Floating Packet Cloud Orbs (drift softly)
      cloudOrbs.forEach((orb, idx) => {
        const ox = width * orb.rx + Math.sin(nowSec * orb.speed + orb.phase) * 5;
        const oy = height * orb.ry + Math.cos(nowSec * orb.speed * 0.8 + orb.phase) * 4;
        const c =
          heat.block > 0.35 && idx % 5 === 2
            ? '#EF4444'
            : heat.warn > 0.35 && idx % 4 === 1
              ? '#F59E0B'
              : orbColors[orb.colorIdx];
        ctx.save();
        ctx.globalAlpha = orb.alpha * 0.8;
        ctx.fillStyle = c;
        ctx.beginPath();
        ctx.arc(ox, oy, orb.r, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      });

      // 3. Botanical / Neural Fan Dendrites + Collector Trunks (Zone 1 & Zone 2)
      stemYs.forEach((syFrac, sIdx) => {
        const stemY = height * syFrac;
        const laneCol =
          sIdx === 2 && heat.block > 0.2
            ? '#EF4444'
            : sIdx === 0 && heat.warn > 0.2
              ? '#F59E0B'
              : laneColors[sIdx];
        const mergeX = width * 0.21;
        const gateX = width * 0.455;

        // 7 fanning dendrites curving smoothly into the collector hub
        for (let t = 0; t < 7; t++) {
          const offset = ((t - 3) / 3) * height * 0.135;
          const sx = width * (0.04 + seededUnit(sIdx * 10 + t, 9) * 0.055);
          const sy = Math.max(height * 0.07, Math.min(height * 0.93, stemY + offset));
          ctx.save();
          ctx.strokeStyle = laneCol;
          ctx.globalAlpha = 0.45 + seededUnit(t, sIdx + 3) * 0.28;
          ctx.lineWidth = 1.1;
          ctx.beginPath();
          ctx.moveTo(sx, sy);
          ctx.bezierCurveTo(width * 0.135, sy, width * 0.14, stemY, mergeX, stemY);
          ctx.stroke();

          // Tiny glowing twig tip dot
          ctx.globalAlpha = 0.9;
          ctx.fillStyle = laneCol;
          ctx.beginPath();
          ctx.arc(sx, sy, 2.3, 0, Math.PI * 2);
          ctx.fill();
          ctx.restore();
        }

        // Tapered collector glow + straight signal trunk to spectrum gate
        ctx.save();
        const grad = ctx.createLinearGradient(mergeX - 10, stemY, gateX, stemY);
        grad.addColorStop(0, laneCol);
        grad.addColorStop(1, laneCol);
        ctx.strokeStyle = grad;
        ctx.globalAlpha = 0.85;
        ctx.lineWidth = 1.8;
        ctx.beginPath();
        ctx.moveTo(mergeX, stemY);
        ctx.lineTo(gateX, stemY);
        ctx.stroke();

        // Stem hub node + gate endpoint dot
        ctx.shadowColor = laneCol;
        ctx.shadowBlur = 10;
        ctx.fillStyle = laneCol;
        ctx.beginPath();
        ctx.arc(mergeX, stemY, 3.2, 0, Math.PI * 2);
        ctx.arc(gateX, stemY, 4.2, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      });

      // 4. Vertical 45-Feature Spectrum Barcode Gate (Inspired by the horizontal bar in ref image)
      const barX = width * 0.476;
      const barTop = height * 0.10;
      const barSpan = height * 0.80;
      const tickCount = 45;
      const tickStep = barSpan / tickCount;
      for (let k = 0; k < tickCount; k++) {
        const ty = barTop + k * tickStep;
        const pulse = 0.5 + 0.5 * Math.sin(nowSec * 3.8 + k * 0.55);
        const tickW = 6 + pulse * 6 + heat.anomaly * 4;
        const barColor =
          heat.block > 0.35 && k % 3 === 0
            ? '#EF4444'
            : heat.warn > 0.35 && k % 4 === 1
              ? '#F59E0B'
              : RIBBON_PALETTE[k % RIBBON_PALETTE.length];
        ctx.save();
        ctx.globalAlpha = 0.45 + pulse * 0.5;
        ctx.fillStyle = barColor;
        ctx.fillRect(barX - tickW / 2, ty, tickW, Math.max(1.8, tickStep * 0.52));
        ctx.restore();
      }

      // 5. Sweeping Crossed Alluvial Neural Ribbons (Zone 4: Detection -> Scorer)
      const ribbonCount = 28;
      const ribLeftX = width * 0.495;
      const ribRightX = width * 0.845;
      for (let r = 0; r < ribbonCount; r++) {
        const startY = height * (0.12 + (r / (ribbonCount - 1)) * 0.76);
        const targetGroup = (r * 7 + (r % 3) * 2) % 4;
        const endSpread = ((r % 7) - 3) * 2.4;
        const endY = height * (0.18 + targetGroup * 0.21) + endSpread;
        const bend = Math.sin(r * 1.37 + nowSec * 0.5) * height * 0.13;
        const col =
          heat.block > 0.4 && targetGroup === 2
            ? '#EF4444'
            : heat.warn > 0.4 && targetGroup === 0
              ? '#FBBF24'
              : RIBBON_PALETTE[r % RIBBON_PALETTE.length];

        ctx.save();
        ctx.strokeStyle = col;
        ctx.globalAlpha = r % 3 === 0 ? 0.32 : 0.17;
        ctx.lineWidth = r % 4 === 0 ? 3.2 : 1.7;
        ctx.beginPath();
        ctx.moveTo(ribLeftX, startY);
        ctx.bezierCurveTo(
          width * 0.615,
          startY + bend,
          width * 0.725,
          endY - bend,
          ribRightX,
          endY
        );
        ctx.stroke();

        // Crisp spectrum stub block right next to the barcode gate (just like ref image!)
        ctx.globalAlpha = 0.82;
        ctx.fillStyle = col;
        ctx.fillRect(ribLeftX - 4, startY - 3, 5, 6);
        ctx.restore();
      }

      // 6. Final Outcome Stems & Policy Terminals (Zone 5: Scorer -> Firewall Action)
      for (let lane = 0; lane < 4; lane++) {
        const oy = height * (0.18 + lane * 0.21);
        const termCol =
          lane === 2 && heat.block > 0.2
            ? '#EF4444'
            : lane === 0 && heat.warn > 0.2
              ? '#F59E0B'
              : ['#38BDF8', '#2DD4BF', '#FB7185', '#A3E635'][lane];
        ctx.save();
        ctx.strokeStyle = termCol;
        ctx.globalAlpha = 0.85;
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.moveTo(width * 0.845, oy);
        ctx.lineTo(width * 0.945, oy);
        ctx.stroke();

        ctx.shadowColor = termCol;
        ctx.shadowBlur = 12;
        ctx.fillStyle = termCol;
        ctx.beginPath();
        ctx.arc(width * 0.845, oy, 3.6, 0, Math.PI * 2);
        ctx.arc(width * 0.945, oy, 4.8, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      }

      // 7. Ambient baseline flow + Live Packet Particles traveling full width
      if (particlesRef.current.length < 7 && Math.random() < 0.08) {
        const li = Math.floor(Math.random() * 4);
        particlesRef.current.push({
          t: 0,
          speed: 0.19 + Math.random() * 0.08,
          color: laneColors[li],
          radius: 2.7,
          blocked: false,
          laneIndex: li,
          twigIndex: Math.floor(Math.random() * 6),
          ribbonIndex: Math.floor(Math.random() * 28),
          trail: [],
        });
      }

      const nextParticles = [];
      for (const p of particlesRef.current) {
        p.t += dt * p.speed;
        if (p.t < 0) {
          nextParticles.push(p);
          continue;
        }
        if (p.t >= 1) {
          if (p.blocked) {
            ripplesRef.current.push({
              x: width * 0.945,
              y: height * (0.18 + 2 * 0.21),
              r: 6,
              alpha: 0.95,
              color: p.color,
            });
          }
          continue;
        }

        const pos = sampleParticlePath(p, width, height, nowSec);
        p.trail.push(pos);
        if (p.trail.length > 10) p.trail.shift();

        for (let k = 0; k < p.trail.length - 1; k++) {
          const pt = p.trail[k];
          const frac = (k + 1) / p.trail.length;
          ctx.fillStyle = p.color;
          ctx.globalAlpha = frac * 0.35;
          ctx.beginPath();
          ctx.arc(pt.x, pt.y, p.radius * frac * 0.85, 0, Math.PI * 2);
          ctx.fill();
        }

        ctx.save();
        ctx.globalAlpha = 0.98;
        ctx.shadowColor = p.color;
        ctx.shadowBlur = 14;
        ctx.fillStyle = p.color;
        ctx.beginPath();
        ctx.arc(pos.x, pos.y, p.radius, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = '#F8FAFC';
        ctx.beginPath();
        ctx.arc(pos.x, pos.y, p.radius * 0.42, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();

        nextParticles.push(p);
      }
      particlesRef.current = nextParticles;

      // 8. Expanding Policy Block Ripples on Firewall Terminal
      const nextRipples = [];
      for (const rip of ripplesRef.current) {
        rip.r += dt * 52;
        rip.alpha -= dt * 1.45;
        if (rip.alpha <= 0) continue;
        ctx.save();
        ctx.strokeStyle = rip.color;
        ctx.globalAlpha = Math.max(0, rip.alpha);
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(rip.x, rip.y, rip.r, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
        nextRipples.push(rip);
      }
      ripplesRef.current = nextRipples;

      ctx.restore();
      raf = requestAnimationFrame(render);
    };

    raf = requestAnimationFrame(render);
    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
    };
  }, [isActive]);

  // Dual Anomaly Score & Throughput Sparkline
  useEffect(() => {
    const canvas = sparkCanvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    const w = canvas.clientWidth || 320;
    const h = canvas.clientHeight || 110;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);

    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.fillStyle = '#05070B';
    ctx.fillRect(0, 0, w, h);

    ctx.strokeStyle = '#121926';
    ctx.lineWidth = 1;
    [0.25, 0.5, 0.75].forEach(frac => {
      const y = Math.round(h * frac) + 0.5;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    });

    const pts = sparkPoints;
    if (pts.length >= 2) {
      const maxPps = Math.max(30, ...pts.map(p => p.pps));
      const stepX = w / Math.max(1, pts.length - 1);

      ctx.beginPath();
      pts.forEach((p, idx) => {
        const x = idx * stepX;
        const y = h - 8 - (p.pps / maxPps) * (h - 20);
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = '#06B6D4';
      ctx.lineWidth = 2;
      ctx.stroke();
      ctx.lineTo(w, h);
      ctx.lineTo(0, h);
      ctx.closePath();
      ctx.fillStyle = 'rgba(6, 182, 212, 0.14)';
      ctx.fill();

      const latestAnom = pts[pts.length - 1]?.anomaly ?? 0;
      ctx.beginPath();
      pts.forEach((p, idx) => {
        const x = idx * stepX;
        const y = h - 8 - Math.min(1, Math.max(0, p.anomaly)) * (h - 20);
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = latestAnom >= 0.7 ? '#EF4444' : '#F59E0B';
      ctx.lineWidth = 2;
      ctx.stroke();
    }
    ctx.restore();
  }, [sparkPoints]);

  const selectedNode = useMemo(
    () => (selectedNodeId ? nodes[selectedNodeId] : null),
    [nodes, selectedNodeId]
  );

  const filteredEventLog = useMemo(() => {
    if (!selectedNodeId) return eventLog;
    if (selectedNodeId === 'detector') {
      return eventLog.filter(
        ev => Boolean(ev.rule_triggered) || (ev.ml_prediction && ev.ml_prediction !== 'Normal')
      );
    }
    if (selectedNodeId === 'scorer') {
      return eventLog.filter(ev => Number(ev.anomaly_score || 0) >= 0.45 || ev.action !== 'PASS');
    }
    if (selectedNodeId === 'responder') {
      return eventLog.filter(ev => ev.action === 'BLOCK' || ev.action === 'WARN');
    }
    return eventLog;
  }, [eventLog, selectedNodeId]);

  const handleInspectEvent = ev => {
    setSelectedNodeId('responder');
    setNodes(prev => ({
      ...prev,
      responder: {
        ...prev.responder,
        status: ev.action || 'PASS',
        latency_ms: ev.latency_ms ?? prev.responder.latency_ms,
        last_packet: ev,
      },
    }));
  };

  const latestMetrics = sparkPoints[sparkPoints.length - 1] ?? { anomaly: 0, pps: 0 };

  return (
    <div
      style={{
        backgroundColor: '#090E1B',
        border: '1px solid #334155',
        borderTopColor: 'rgba(255, 255, 255, 0.14)',
        borderRadius: 16,
        padding: 16,
        fontFamily: MONO_FONT,
        color: '#F8FAFC',
        boxShadow: '0 22px 55px rgba(0, 0, 0, 0.68)',
      }}
    >
      {/* Top Mission Control Header */}
      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 12,
          paddingBottom: 12,
          borderBottom: '1px solid #334155',
        }}
      >
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span
              style={{
                width: 9,
                height: 9,
                borderRadius: 99,
                backgroundColor:
                  streamMode === 'demo'
                    ? '#F59E0B'
                    : wsState === 'connected'
                      ? '#22D3EE'
                      : '#EF4444',
                boxShadow:
                  wsState === 'connected'
                    ? '0 0 10px #22D3EE'
                    : '0 0 8px rgba(239,68,68,0.6)',
              }}
            />
            <span
              style={{
                fontSize: 14,
                fontWeight: 800,
                letterSpacing: '0.07em',
                color: '#F8FAFC',
              }}
            >
              LIVE NIDS SYSTEM PIPELINE VISUALIZER
            </span>
          </div>
          <div style={{ fontSize: 12, color: '#CBD5E1', marginTop: 4 }}>
            HORIZONTAL PACKET DENDRITES → 45-FEATURE SPECTRUM GATE → ALLUVIAL NEURAL RIBBONS
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span
            style={{
              fontSize: 11,
              padding: '5px 12px',
              borderRadius: 6,
              border: `1px solid ${streamMode === 'demo' ? '#78350F' : '#164E63'}`,
              backgroundColor: streamMode === 'demo' ? 'rgba(245, 158, 11, 0.12)' : 'rgba(6, 182, 212, 0.1)',
              color: streamMode === 'demo' ? '#FBBF24' : '#22D3EE',
              fontWeight: 700,
              letterSpacing: '0.04em',
            }}
          >
            {streamMode === 'demo' ? 'DEMO SANDBOX ACTIVE' : 'REAL LIVE TELEMETRY'}
          </span>
          <span
            style={{
              fontSize: 11,
              padding: '5px 12px',
              borderRadius: 6,
              border: '1px solid #334155',
              backgroundColor: '#070B14',
              color:
                wsState === 'connected'
                  ? '#67E8F9'
                  : streamMode === 'demo'
                    ? '#FCD34D'
                    : '#FCA5A5',
              fontWeight: 700,
            }}
          >
            {streamMode === 'demo'
              ? `SCENARIO: ${String(lastScenario).toUpperCase()}`
              : wsState === 'connected'
                ? 'WS /ws/telemetry CONNECTED'
                : wsState === 'connecting'
                  ? 'WS CONNECTING...'
                  : 'WS DISCONNECTED'}
          </span>
        </div>
      </div>

      {/* Real NIDS Pipeline Telemetry KPIs */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(135px, 1fr))',
          gap: 8,
          marginTop: 12,
        }}
      >
        {[
          {
            label: 'PIPELINE LATENCY',
            value: `${NODE_DEFS.reduce((acc, d) => acc + Number(nodes[d.id]?.latency_ms || 0), 0).toFixed(2)} ms`,
            sub: '5-stage end-to-end',
            color: '#67E8F9',
          },
          {
            label: 'WIRE THROUGHPUT',
            value: `${Number(latestMetrics.pps || 0).toFixed(0)} pkt/s`,
            sub: `${((latestMetrics.pps * 512 * 8) / 1_000_000).toFixed(2)} Mbps est`,
            color: '#38BDF8',
          },
          {
            label: 'QUEUE PRESSURE',
            value: `${NODE_DEFS.reduce((acc, d) => acc + Number(nodes[d.id]?.queue_depth || 0), 0)} frames`,
            sub: '0.0% ring drop',
            color: '#6EE7B7',
          },
          {
            label: 'BLOCK / WARN RATIO',
            value: `${eventLog.filter((e) => e.action === 'BLOCK').length} / ${eventLog.filter((e) => e.action === 'WARN').length}`,
            sub: `from ${eventLog.length} recent`,
            color: '#FCA5A5',
          },
          {
            label: 'ANOMALY PEAK',
            value: Number(latestMetrics.anomaly || 0).toFixed(3),
            sub: 'IsoForest + 1D-CNN',
            color: latestMetrics.anomaly >= 0.65 ? '#FCA5A5' : '#FCD34D',
          },
          {
            label: 'ENGINE EVENTS',
            value: String(nodes.responder?.processed || 0),
            sub: 'Scored + Correlated',
            color: '#D8B4FE',
          },
        ].map((kpi) => (
          <div
            key={kpi.label}
            style={{
              backgroundColor: '#050810',
              border: '1px solid #334155',
              borderRadius: 10,
              padding: '8px 10px',
            }}
          >
            <div style={{ fontSize: 10, fontWeight: 700, color: '#94A3B8' }}>
              {kpi.label}
            </div>
            <div style={{ fontSize: 14, fontWeight: 900, color: kpi.color, marginTop: 2 }}>
              {kpi.value}
            </div>
            <div style={{ fontSize: 10.5, color: '#CBD5E1', marginTop: 1 }}>
              {kpi.sub}
            </div>
          </div>
        ))}
      </div>

      {/* Pipeline Stage + Side Inspector */}
      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          gap: 12,
          marginTop: 12,
        }}
      >
        <div style={{ flex: '1 1 640px', minWidth: 280 }}>
          {/* Cinema-wide 60FPS Generative Canvas */}
          <div
            ref={stageRef}
            style={{
              position: 'relative',
              width: '100%',
              height: 300,
              borderRadius: 12,
              border: '1px solid #131C2B',
              overflow: 'hidden',
              backgroundColor: '#07090D',
            }}
          >
            <canvas
              ref={canvasRef}
              style={{
                display: 'block',
                width: '100%',
                height: '100%',
              }}
            />
          </div>

          {/* 5 Live Node Cards Row */}
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
              gap: 10,
              marginTop: 10,
            }}
          >
            {NODE_DEFS.map(def => {
              const node = nodes[def.id];
              const badge = STATUS_STYLE[node.status] || STATUS_STYLE.PASS;
              const isSelected = selectedNodeId === def.id;
              return (
                <button
                  key={def.id}
                  type="button"
                  onClick={() => setSelectedNodeId(isSelected ? null : def.id)}
                  style={{
                    textAlign: 'left',
                    cursor: 'pointer',
                    backgroundColor: isSelected ? '#0E1726' : '#0B0F17',
                    border: `1px solid ${isSelected ? '#22D3EE' : badge.border}`,
                    borderRadius: 12,
                    padding: '10px 12px',
                    color: '#F8FAFC',
                    fontFamily: MONO_FONT,
                    boxShadow: isSelected ? '0 0 0 1px rgba(34,211,238,0.4)' : 'none',
                  }}
                >
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 6,
                    }}
                  >
                    <span style={{ fontSize: 11, color: '#CBD5E1', fontWeight: 700 }}>
                      NODE {def.step}
                    </span>
                    <span
                      style={{
                        fontSize: 11,
                        fontWeight: 800,
                        padding: '2px 8px',
                        borderRadius: 999,
                        color: badge.text,
                        backgroundColor: badge.bg,
                        border: `1px solid ${badge.border}`,
                      }}
                    >
                      {node.status}
                    </span>
                  </div>
                  <div style={{ fontSize: 13, fontWeight: 700, marginTop: 6, color: '#F8FAFC' }}>
                    {def.label}
                  </div>
                  <div style={{ fontSize: 11.5, color: '#CBD5E1', marginTop: 2 }}>{def.sub}</div>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      fontSize: 12,
                      marginTop: 8,
                      paddingTop: 6,
                      borderTop: '1px solid #334155',
                      color: '#E2E8F0',
                    }}
                  >
                    <span>{Number(node.throughput || 0).toFixed(0)} pkt/s</span>
                    <span style={{ color: '#CBD5E1' }}>Q:{node.queue_depth}</span>
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Side Inspector (Opens when any node is clicked) */}
        {selectedNode ? (
          <div
            style={{
              flex: '0 0 310px',
              width: 310,
              maxWidth: '100%',
              backgroundColor: '#0A0E16',
              border: '1px solid #22D3EE',
              borderRadius: 12,
              padding: 14,
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
            }}
          >
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                borderBottom: '1px solid #131C2B',
                paddingBottom: 8,
              }}
            >
              <div>
                <div style={{ fontSize: 10, color: '#22D3EE', fontWeight: 700 }}>
                  NODE INSPECTOR
                </div>
                <div style={{ fontSize: 13, fontWeight: 800, color: '#F8FAFC' }}>
                  {selectedNode.label}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedNodeId(null)}
                aria-label="Close node inspector"
                style={{
                  background: '#131C2B',
                  border: '1px solid #1E293B',
                  color: '#CBD5E1',
                  borderRadius: 6,
                  padding: '3px 8px',
                  cursor: 'pointer',
                  fontFamily: MONO_FONT,
                  fontSize: 12,
                }}
              >
                ×
              </button>
            </div>

            <div
              style={{
                display: 'grid',
                gridTemplateColumns: '1fr 1fr',
                gap: 8,
                fontSize: 11,
              }}
            >
              <div style={{ background: '#07090D', padding: 8, borderRadius: 8, border: '1px solid #131C2B' }}>
                <div style={{ color: '#64748B', fontSize: 10 }}>THROUGHPUT</div>
                <div style={{ color: '#22D3EE', fontWeight: 700, marginTop: 2 }}>
                  {Number(selectedNode.throughput || 0).toFixed(1)} pkt/s
                </div>
              </div>
              <div style={{ background: '#07090D', padding: 8, borderRadius: 8, border: '1px solid #131C2B' }}>
                <div style={{ color: '#64748B', fontSize: 10 }}>QUEUE DEPTH</div>
                <div style={{ color: '#F8FAFC', fontWeight: 700, marginTop: 2 }}>
                  {selectedNode.queue_depth} frames
                </div>
              </div>
              <div style={{ background: '#07090D', padding: 8, borderRadius: 8, border: '1px solid #131C2B' }}>
                <div style={{ color: '#64748B', fontSize: 10 }}>STAGE LATENCY</div>
                <div style={{ color: '#FBBF24', fontWeight: 700, marginTop: 2 }}>
                  {Number(selectedNode.latency_ms || 0).toFixed(2)} ms
                </div>
              </div>
              <div style={{ background: '#07090D', padding: 8, borderRadius: 8, border: '1px solid #131C2B' }}>
                <div style={{ color: '#64748B', fontSize: 10 }}>PROCESSED</div>
                <div style={{ color: '#6EE7B7', fontWeight: 700, marginTop: 2 }}>
                  {selectedNode.processed} total
                </div>
              </div>
            </div>

            <div>
              <div style={{ fontSize: 10, color: '#64748B', marginBottom: 5, fontWeight: 700 }}>
                LAST PROCESSED PACKET PAYLOAD
              </div>
              <pre
                style={{
                  margin: 0,
                  background: '#05070B',
                  border: '1px solid #131C2B',
                  borderRadius: 8,
                  padding: 10,
                  fontSize: 10.5,
                  lineHeight: 1.45,
                  color: '#A5F3FC',
                  overflowX: 'auto',
                  maxHeight: 260,
                  fontFamily: MONO_FONT,
                }}
              >
                {selectedNode.last_packet
                  ? JSON.stringify(selectedNode.last_packet, null, 2)
                  : 'Awaiting packet frames on pipeline...'}
              </pre>
            </div>
          </div>
        ) : null}
      </div>

      {/* Bottom 3-Panel Telemetry Dock */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(270px, 1fr))',
          gap: 12,
          marginTop: 14,
          paddingTop: 14,
          borderTop: '1px solid #334155',
        }}
      >
        {/* Dock 1: Live Packet & Detection Event Stream */}
        <div
          style={{
            backgroundColor: '#060912',
            border: '1px solid #334155',
            borderRadius: 12,
            padding: 12,
            display: 'flex',
            flexDirection: 'column',
          }}
        >
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              marginBottom: 8,
              gap: 6,
            }}
          >
            <span style={{ fontSize: 12, fontWeight: 800, color: '#F8FAFC' }}>
              LIVE PACKET &amp; DETECTION STREAM
            </span>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              {selectedNode ? (
                <button
                  type="button"
                  onClick={() => setSelectedNodeId(null)}
                  style={{
                    fontSize: 10,
                    fontFamily: MONO_FONT,
                    fontWeight: 700,
                    color: '#22D3EE',
                    background: 'rgba(6, 182, 212, 0.14)',
                    border: '1px solid rgba(6, 182, 212, 0.45)',
                    borderRadius: 6,
                    padding: '2px 6px',
                    cursor: 'pointer',
                  }}
                >
                  Filter: {selectedNode.label} ×
                </button>
              ) : null}
              <span style={{ fontSize: 11, color: '#CBD5E1', fontWeight: 600 }}>
                {filteredEventLog.length} events
              </span>
            </div>
          </div>
          <div
            style={{
              height: 156,
              overflowY: 'auto',
              display: 'flex',
              flexDirection: 'column',
              gap: 5,
              fontSize: 11.5,
            }}
          >
            {filteredEventLog.length === 0 ? (
              <div style={{ color: '#CBD5E1', paddingTop: 18 }}>
                {selectedNodeId
                  ? `No events matching ${selectedNode?.label ?? selectedNodeId} filter yet.`
                  : 'Waiting for packet telemetry or burst injection...'}
              </div>
            ) : (
              filteredEventLog.map(ev => {
                const badge = STATUS_STYLE[ev.action] || STATUS_STYLE.PASS;
                return (
                  <button
                    key={ev.id}
                    type="button"
                    onClick={() => handleInspectEvent(ev)}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 6,
                      width: '100%',
                      textAlign: 'left',
                      cursor: 'pointer',
                      fontFamily: MONO_FONT,
                      padding: '6px 8px',
                      borderRadius: 6,
                      backgroundColor: '#0B101D',
                      border: '1px solid #334155',
                      borderLeft: `3px solid ${badge.text}`,
                    }}
                  >
                    <div style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      <span style={{ color: '#CBD5E1' }}>{formatClock(ev.timestamp)} </span>
                      <span style={{ color: '#F8FAFC', fontWeight: 600 }}>
                        {ev.src_ip}→{ev.dst_ip}:{ev.dst_port}{' '}
                      </span>
                      <span style={{ color: badge.text, fontWeight: 700 }}>
                        [{ev.rule_triggered || ev.ml_prediction}]
                      </span>
                    </div>
                    <span
                      style={{
                        fontSize: 10.5,
                        fontWeight: 800,
                        color: badge.text,
                        flexShrink: 0,
                      }}
                    >
                      {ev.action}
                    </span>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Dock 2: Real-Time Anomaly Score & Throughput Sparkline */}
        <div
          style={{
            backgroundColor: '#060912',
            border: '1px solid #334155',
            borderRadius: 12,
            padding: 12,
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'space-between',
          }}
        >
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              marginBottom: 8,
            }}
          >
            <span style={{ fontSize: 12, fontWeight: 800, color: '#F8FAFC' }}>
              ANOMALY &amp; THROUGHPUT SPARKLINE
            </span>
            <div style={{ display: 'flex', gap: 10, fontSize: 11.5 }}>
              <span style={{ color: '#67E8F9', fontWeight: 700 }}>
                {latestMetrics.pps.toFixed(0)} pkt/s
              </span>
              <span
                style={{
                  color: latestMetrics.anomaly >= 0.7 ? '#FCA5A5' : '#FCD34D',
                  fontWeight: 700,
                }}
              >
                Anom {latestMetrics.anomaly.toFixed(2)}
              </span>
            </div>
          </div>
          <canvas
            ref={sparkCanvasRef}
            style={{
              width: '100%',
              height: 126,
              display: 'block',
              borderRadius: 8,
              border: '1px solid #334155',
            }}
          />
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              fontSize: 11,
              color: '#CBD5E1',
              marginTop: 6,
            }}
          >
            <span>Cyan: Throughput (pkt/s)</span>
            <span>Amber/Red: Anomaly Score (0.0–1.0)</span>
          </div>
        </div>

        {/* Dock 3: Stream Mode & Demo Sandbox Controls */}
        <div
          style={{
            backgroundColor: '#060912',
            border: '1px solid #1E293B',
            borderRadius: 12,
            padding: 12,
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'space-between',
            gap: 10,
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: 12, fontWeight: 800, color: '#F8FAFC', letterSpacing: '0.04em' }}>
              TELEMETRY SOURCE &amp; MODE LOCK
            </span>
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: '1fr 1fr',
              gap: 6,
              backgroundColor: '#090D16',
              padding: 4,
              borderRadius: 8,
              border: '1px solid #1E293B',
            }}
          >
            <button
              type="button"
              onClick={() => switchStreamMode('live')}
              style={{
                padding: '7px 8px',
                borderRadius: 6,
                border: 'none',
                cursor: 'pointer',
                fontFamily: MONO_FONT,
                fontSize: 11,
                fontWeight: 700,
                backgroundColor: streamMode === 'live' ? 'rgba(6, 182, 212, 0.2)' : 'transparent',
                color: streamMode === 'live' ? '#22D3EE' : '#94A3B8',
              }}
            >
              Real Live Stream
            </button>
            <button
              type="button"
              onClick={() => switchStreamMode('demo')}
              style={{
                padding: '7px 8px',
                borderRadius: 6,
                border: 'none',
                cursor: 'pointer',
                fontFamily: MONO_FONT,
                fontSize: 11,
                fontWeight: 700,
                backgroundColor: streamMode === 'demo' ? 'rgba(245, 158, 11, 0.2)' : 'transparent',
                color: streamMode === 'demo' ? '#FBBF24' : '#94A3B8',
              }}
            >
              Demo Sandbox
            </button>
          </div>

          {streamMode === 'demo' ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <div style={{ fontSize: 10.5, color: '#FCD34D', letterSpacing: '0.03em' }}>
                SIMULATION SANDBOX: Synthetic packet bursts stay isolated from Real Live telemetry.
              </div>
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: '1fr 1fr',
                  gap: 8,
                }}
              >
                {SCENARIO_BUTTONS.map(btn => (
                  <button
                    key={btn.id}
                    type="button"
                    onClick={() => handleInjectBurst(btn.id)}
                    style={{
                      padding: '8px 10px',
                      borderRadius: 8,
                      cursor: 'pointer',
                      fontFamily: MONO_FONT,
                      fontSize: 11,
                      fontWeight: 700,
                      backgroundColor: btn.bg,
                      border: `1px solid ${btn.border}`,
                      color: btn.color,
                    }}
                  >
                    {btn.label}
                  </button>
                ))}
              </div>
            </div>
          ) : !isReadOnly ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <div style={{ fontSize: 10.5, color: '#67E8F9', letterSpacing: '0.03em' }}>
                ADMIN LIVE TEST INJECT: Dispatches controlled bursts through /ws/telemetry engine.
              </div>
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: '1fr 1fr',
                  gap: 8,
                }}
              >
                {SCENARIO_BUTTONS.map(btn => (
                  <button
                    key={btn.id}
                    type="button"
                    onClick={() => handleInjectBurst(btn.id)}
                    style={{
                      padding: '8px 10px',
                      borderRadius: 8,
                      cursor: 'pointer',
                      fontFamily: MONO_FONT,
                      fontSize: 11,
                      fontWeight: 700,
                      backgroundColor: btn.bg,
                      border: `1px solid ${btn.border}`,
                      color: btn.color,
                    }}
                  >
                    {btn.label}
                  </button>
                ))}
              </div>
              {liveInjectStatus ? (
                <div style={{ fontSize: 10.5, fontFamily: MONO_FONT, color: '#6EE7B7' }}>
                  {liveInjectStatus}
                </div>
              ) : null}
            </div>
          ) : (
            <div
              style={{
                borderRadius: 8,
                border: '1px solid #1E293B',
                backgroundColor: '#090D16',
                padding: '10px 12px',
                display: 'flex',
                flexDirection: 'column',
                gap: 8,
              }}
            >
              <div style={{ fontSize: 11, fontWeight: 700, color: '#67E8F9' }}>
                LIVE TELEMETRY LOCKED (VIEWER READ-ONLY)
              </div>
              <div style={{ fontSize: 11, lineHeight: 1.45, color: '#94A3B8' }}>
                Sign in as admin to inject live telemetry verification bursts or open the isolated Demo Sandbox.
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                {onRequestLogin ? (
                  <button
                    type="button"
                    onClick={onRequestLogin}
                    style={{
                      padding: '6px 10px',
                      borderRadius: 6,
                      cursor: 'pointer',
                      fontFamily: MONO_FONT,
                      fontSize: 10.5,
                      fontWeight: 700,
                      backgroundColor: 'rgba(6,182,212,0.14)',
                      border: '1px solid #155E75',
                      color: '#67E8F9',
                    }}
                  >
                    Admin Sign In
                  </button>
                ) : null}
                <button
                  type="button"
                  onClick={() => switchStreamMode('demo')}
                  style={{
                    padding: '6px 10px',
                    borderRadius: 6,
                    cursor: 'pointer',
                    fontFamily: MONO_FONT,
                    fontSize: 10.5,
                    fontWeight: 700,
                    backgroundColor: 'rgba(245,158,11,0.1)',
                    border: '1px solid #78350F',
                    color: '#FBBF24',
                  }}
                >
                  Open Demo Sandbox →
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default ArchitectureLiveVisualizer;
