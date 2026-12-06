'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import { EffectComposer } from 'three/examples/jsm/postprocessing/EffectComposer.js';
import { RenderPass } from 'three/examples/jsm/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/examples/jsm/postprocessing/UnrealBloomPass.js';
import { mergeGeometries } from 'three/examples/jsm/utils/BufferGeometryUtils.js';
import { fetchSystemProfile, getApiBaseUrl } from '@/lib/api';
import { useNidsStore } from '@/store/useNidsStore';

const MONO_FONT =
  '"JetBrains Mono", "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';

const SECTORS = [
  {
    id: 'ingress',
    code: 'SEC-01',
    name: 'NIC & Packet Ingress',
    role: 'Outer Titanium Shroud & 72-Vane Turbine Array',
    nominalColor: '#F59E0B',
    nominalEdge: '#FDE68A',
  },
  {
    id: 'flow',
    code: 'SEC-02',
    name: '10s Flow & Gimbal Caliper',
    role: 'Engraved Vernier Azimuth Drums & 45-dim Extractor',
    nominalColor: '#D97706',
    nominalEdge: '#FBBF24',
  },
  {
    id: 'neural',
    code: 'SEC-03',
    name: 'Vascular Neural Conduits',
    role: '3D Spline Matrix · RF + 1D-CNN + IsoForest',
    nominalColor: '#F97316',
    nominalEdge: '#FDBA74',
  },
  {
    id: 'app_layer',
    code: 'SEC-04',
    name: 'Optical Containment Shell',
    role: 'Fresnel Field Sphere & Orbital Reticle Trackers',
    nominalColor: '#38BDF8',
    nominalEdge: '#BAE6FD',
  },
  {
    id: 'firewall',
    code: 'SEC-05',
    name: 'Mechanical Iris & Policy Core',
    role: '12-Blade Actuator Aperture & SQLite WAL Gate',
    nominalColor: '#FBBF24',
    nominalEdge: '#FEF08A',
  },
];

function createEmptyDamage() {
  return {
    ingress: 0,
    flow: 0,
    neural: 0,
    app_layer: 0,
    firewall: 0,
  };
}

/**
 * Compute sector visual progression:
 * - 0       : Nominal Hologram Color (warm gold/amber/cyan)
 * - 1..39   : Live Attack Vivid Red (#FF2A2A)
 * - 40..99  : Darkening Crimson Blood (#DC2626 -> #7F1D1D -> #2C0404)
 * - 100     : Destroyed Dead Black (#040406), stalled rotation & extinguished channels
 */
export function sectorVisualForDamage(damageRaw, sectorSpec) {
  const dmg = Math.max(0, Math.min(100, Number(damageRaw) || 0));
  if (dmg >= 100) {
    return {
      hex: '#040406',
      edgeHex: '#18181B',
      textHex: '#71717A',
      status: 'DESTROYED',
      emissiveIntensity: 0.0,
      opacity: 0.2,
      rotMult: 0.0,
    };
  }
  if (dmg <= 0) {
    return {
      hex: sectorSpec?.nominalColor || '#F59E0B',
      edgeHex: sectorSpec?.nominalEdge || '#FDE68A',
      textHex: '#FCD34D',
      status: 'NOMINAL',
      emissiveIntensity: 1.0,
      opacity: 0.94,
      rotMult: 1.0,
    };
  }
  if (dmg < 40) {
    return {
      hex: '#FF2A2A',
      edgeHex: '#FCA5A5',
      textHex: '#FCA5A5',
      status: 'UNDER ATTACK',
      emissiveIntensity: 1.45,
      opacity: 0.98,
      rotMult: 1.45,
    };
  }
  const k = (dmg - 40) / 59;
  const r = Math.round(220 - k * 176);
  const g = Math.round(28 - k * 24);
  const b = Math.round(28 - k * 24);
  const hex = `#${r.toString(16).padStart(2, '0')}${g.toString(16).padStart(2, '0')}${b.toString(16).padStart(2, '0')}`;
  return {
    hex,
    edgeHex: hex,
    textHex: k > 0.55 ? '#F87171' : '#FCA5A5',
    status: dmg >= 75 ? 'CRITICAL DAMAGE' : 'HIGH DAMAGE',
    emissiveIntensity: 0.92 - k * 0.72,
    opacity: 0.9 - k * 0.35,
    rotMult: Math.max(0.14, 1.0 - k * 0.84),
  };
}

function mapAttackToDamage(family, rule, severity) {
  const sevMult =
    severity === 'CRITICAL' || severity === 'blocked'
      ? 1.3
      : severity === 'HIGH'
        ? 1.0
        : 0.65;
  const f = String(family || '').toLowerCase();
  const r = String(rule || '').toUpperCase();
  const deltas = {};
  if (r.includes('SYN_FLOOD') || f === 'dos') {
    deltas.ingress = Math.round(22 * sevMult);
    deltas.flow = Math.round(14 * sevMult);
    deltas.firewall = Math.round(8 * sevMult);
  } else if (r.includes('PORT_SCAN') || f === 'probe') {
    deltas.ingress = Math.round(16 * sevMult);
    deltas.firewall = Math.round(10 * sevMult);
  } else if (r.includes('ICMP')) {
    deltas.flow = Math.round(18 * sevMult);
    deltas.ingress = Math.round(10 * sevMult);
  } else if (r.includes('SQLI') || f === 'r2l') {
    deltas.app_layer = Math.round(24 * sevMult);
    deltas.firewall = Math.round(12 * sevMult);
  } else if (f === 'u2r' || f === 'anomaly') {
    deltas.neural = Math.round(24 * sevMult);
    deltas.firewall = Math.round(10 * sevMult);
  } else {
    deltas.neural = 12;
  }
  return deltas;
}

function makeRng(seed = 1337) {
  let s = seed;
  return () => {
    s = (s * 1664525 + 1013904223) % 4294967296;
    return s / 4294967296;
  };
}

/** Create procedural dark studio softbox environment so titanium/obsidian surfaces reflect real highlights. */
function buildStudioEnvironment(renderer) {
  const pmrem = new THREE.PMREMGenerator(renderer);
  pmrem.compileEquirectangularShader();
  const envScene = new THREE.Scene();
  envScene.background = new THREE.Color(0x03050a);

  const addPanel = (colorHex, intensity, pos, rot, size) => {
    const geo = new THREE.PlaneGeometry(size[0], size[1]);
    const mat = new THREE.MeshBasicMaterial({
      color: new THREE.Color(colorHex).multiplyScalar(intensity),
      side: THREE.DoubleSide,
    });
    const mesh = new THREE.Mesh(geo, mat);
    mesh.position.set(pos[0], pos[1], pos[2]);
    mesh.rotation.set(rot[0], rot[1], rot[2]);
    envScene.add(mesh);
    return { geo, mat };
  };

  const parts = [
    addPanel(0x38bdf8, 3.2, [-8, 6, 4], [0.4, 0.9, 0], [10, 2.2]),
    addPanel(0xf59e0b, 3.0, [8, -4, 5], [-0.3, -0.85, 0], [9, 1.8]),
    addPanel(0xe0f2fe, 2.4, [0, 10, -2], [Math.PI / 2, 0, 0], [14, 1.4]),
    addPanel(0x1e293b, 1.2, [0, -9, 3], [-Math.PI / 2, 0, 0], [16, 16]),
  ];

  const target = pmrem.fromScene(envScene, 0.04);
  for (const p of parts) {
    p.geo.dispose();
    p.mat.dispose();
  }
  pmrem.dispose();
  return target;
}

/** High-DPI 2048x256 engraved Vernier telemetry dial texture (degree ticks + FUI markings). */
function createEngravedDialTexture(maxAniso = 4) {
  const w = 2048;
  const h = 256;
  const canvas = document.createElement('canvas');
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.clearRect(0, 0, w, h);

    // Top and bottom razor border rules
    ctx.fillStyle = 'rgba(255, 255, 255, 0.72)';
    ctx.fillRect(0, 18, w, 3);
    ctx.fillRect(0, h - 22, w, 3);

    // 360 degree precision graduations
    const ticks = 360;
    for (let i = 0; i < ticks; i += 1) {
      const x = (i / ticks) * w;
      const isMajor = i % 30 === 0;
      const isMid = i % 10 === 0;
      const isFive = i % 5 === 0;

      ctx.fillStyle = isMajor
        ? 'rgba(255, 255, 255, 0.98)'
        : isMid
          ? 'rgba(255, 255, 255, 0.78)'
          : 'rgba(255, 255, 255, 0.34)';

      const tickH = isMajor ? 56 : isMid ? 36 : isFive ? 22 : 13;
      ctx.fillRect(Math.round(x), 24, isMajor ? 3 : 2, tickH);
      ctx.fillRect(Math.round(x), h - 26 - tickH * 0.55, 2, tickH * 0.55);

      if (isMajor) {
        ctx.font = '700 26px "JetBrains Mono", Consolas, monospace';
        ctx.fillStyle = 'rgba(255, 255, 255, 0.95)';
        ctx.fillText(`${String(i).padStart(3, '0')}°`, x + 8, 128);
      } else if (i % 45 === 15) {
        ctx.font = '600 16px "JetBrains Mono", Consolas, monospace';
        ctx.fillStyle = 'rgba(255, 255, 255, 0.58)';
        const tags = ['BPF-CAP', 'NSL-45D', '1D-CNN', 'SYN-WND', 'WAL-DB', 'ISO-NOV', 'RF-ENS', 'PKT-RX'];
        ctx.fillText(tags[(Math.floor(i / 45)) % tags.length], x + 8, 168);
      }
    }

    // Segmented Vernier slot band along lower band
    for (let i = 0; i < 72; i += 1) {
      if (i % 6 === 2 || i % 9 === 4) continue;
      const x = (i / 72) * w;
      ctx.fillStyle = i % 3 === 0 ? 'rgba(255,255,255,0.85)' : 'rgba(255,255,255,0.32)';
      ctx.fillRect(x, 186, w / 72 - 8, 12);
    }
  }
  const tex = new THREE.CanvasTexture(canvas);
  tex.wrapS = THREE.RepeatWrapping;
  tex.wrapT = THREE.ClampToEdgeWrapping;
  tex.anisotropy = Math.min(8, maxAniso);
  tex.needsUpdate = true;
  return tex;
}

/** Soft radial glow texture for photon particles. */
function createGlowSpriteTexture() {
  const size = 64;
  const c = document.createElement('canvas');
  c.width = size;
  c.height = size;
  const g = c.getContext('2d');
  if (g) {
    const grad = g.createRadialGradient(32, 32, 0, 32, 32, 32);
    grad.addColorStop(0, 'rgba(255,255,255,1)');
    grad.addColorStop(0.24, 'rgba(255,255,255,0.86)');
    grad.addColorStop(0.6, 'rgba(255,255,255,0.18)');
    grad.addColorStop(1, 'rgba(255,255,255,0)');
    g.fillStyle = grad;
    g.fillRect(0, 0, size, size);
  }
  const tex = new THREE.CanvasTexture(c);
  tex.needsUpdate = true;
  return tex;
}

/** Extrude a machined chamfered 3D arc shroud with physical thickness and centered Z. */
function createExtrudedArcShroud(rIn, rOut, thetaStart, thetaLen, depth, bevel = 0.025) {
  const shape = new THREE.Shape();
  shape.absarc(0, 0, rOut, thetaStart, thetaStart + thetaLen, false);
  shape.lineTo(
    Math.cos(thetaStart + thetaLen) * rIn,
    Math.sin(thetaStart + thetaLen) * rIn
  );
  shape.absarc(0, 0, rIn, thetaStart + thetaLen, thetaStart, true);
  shape.closePath();

  const geo = new THREE.ExtrudeGeometry(shape, {
    depth,
    bevelEnabled: true,
    bevelThickness: bevel,
    bevelSize: bevel * 0.85,
    bevelSegments: 3,
    curveSegments: 52,
  });
  geo.translate(0, 0, -depth * 0.5);
  geo.computeVertexNormals();
  return geo;
}

/** Sculpted actuator blade shape for the central 12-blade mechanical iris aperture. */
function createIrisBladeGeometry() {
  const shape = new THREE.Shape();
  shape.moveTo(0.0, -0.05);
  shape.quadraticCurveTo(0.32, 0.08, 0.56, 0.24);
  shape.lineTo(0.62, 0.05);
  shape.quadraticCurveTo(0.34, -0.14, 0.04, -0.18);
  shape.closePath();
  const geo = new THREE.ExtrudeGeometry(shape, {
    depth: 0.028,
    bevelEnabled: true,
    bevelThickness: 0.008,
    bevelSize: 0.008,
    bevelSegments: 2,
    curveSegments: 16,
  });
  geo.translate(0, 0, -0.014);
  geo.computeVertexNormals();
  return geo;
}

const SIMPLEX_GLSL = /* glsl */ `
vec3 mod289_v3(vec3 x) { return x - floor(x * (1.0 / 289.0)) * 289.0; }
vec4 mod289_v4(vec4 x) { return x - floor(x * (1.0 / 289.0)) * 289.0; }
vec4 permute_v4(vec4 x) { return mod289_v4(((x * 34.0) + 1.0) * x); }
vec4 taylorInvSqrt(vec4 r) { return 1.79284291400159 - 0.85373472095314 * r; }

float snoise3(vec3 v) {
  const vec2 C = vec2(1.0 / 6.0, 1.0 / 3.0);
  const vec4 D = vec4(0.0, 0.5, 1.0, 2.0);
  vec3 i = floor(v + dot(v, C.yyy));
  vec3 x0 = v - i + dot(i, C.xxx);
  vec3 g = step(x0.yzx, x0.xyz);
  vec3 l = 1.0 - g;
  vec3 i1 = min(g.xyz, l.zxy);
  vec3 i2 = max(g.xyz, l.zxy);
  vec3 x1 = x0 - i1 + C.xxx;
  vec3 x2 = x0 - i2 + C.yyy;
  vec3 x3 = x0 - D.yyy;
  i = mod289_v3(i);
  vec4 p = permute_v4(permute_v4(permute_v4(
    i.z + vec4(0.0, i1.z, i2.z, 1.0))
    + i.y + vec4(0.0, i1.y, i2.y, 1.0))
    + i.x + vec4(0.0, i1.x, i2.x, 1.0));
  float n_ = 0.142857142857;
  vec3 ns = n_ * D.wyz - D.xzx;
  vec4 j = p - 49.0 * floor(p * ns.z * ns.z);
  vec4 x_ = floor(j * ns.z);
  vec4 y_ = floor(j - 7.0 * x_);
  vec4 x = x_ * ns.x + ns.yyyy;
  vec4 y = y_ * ns.x + ns.yyyy;
  vec4 h = 1.0 - abs(x) - abs(y);
  vec4 b0 = vec4(x.xy, y.xy);
  vec4 b1 = vec4(x.zw, y.zw);
  vec4 s0 = floor(b0) * 2.0 + 1.0;
  vec4 s1 = floor(b1) * 2.0 + 1.0;
  vec4 sh = -step(h, vec4(0.0));
  vec4 a0 = b0.xzyw + s0.xzyw * sh.xxyy;
  vec4 a1 = b1.xzyw + s1.xzyw * sh.zzww;
  vec3 p0 = vec3(a0.xy, h.x);
  vec3 p1 = vec3(a0.zw, h.y);
  vec3 p2 = vec3(a1.xy, h.z);
  vec3 p3 = vec3(a1.zw, h.w);
  vec4 norm = taylorInvSqrt(vec4(dot(p0, p0), dot(p1, p1), dot(p2, p2), dot(p3, p3)));
  p0 *= norm.x; p1 *= norm.y; p2 *= norm.z; p3 *= norm.w;
  vec4 m = max(0.6 - vec4(dot(x0, x0), dot(x1, x1), dot(x2, x2), dot(x3, x3)), 0.0);
  m = m * m;
  return 42.0 * dot(m * m, vec4(dot(p0, x0), dot(p1, x1), dot(p2, x2), dot(p3, x3)));
}
`;

export function SystemCore3D({ isActive = true, metrics = null }) {
  const outerWrapRef = useRef(null);
  const canvasHostRef = useRef(null);
  const controlsRef = useRef(null);
  const cameraRef = useRef(null);

  const [mode, setMode] = useState('live'); // 'live' | 'demo'
  const [realDamage, setRealDamage] = useState(createEmptyDamage);
  const [demoDamage, setDemoDamage] = useState(createEmptyDamage);
  const [selectedSector, setSelectedSector] = useState('neural');
  const [hoveredSector, setHoveredSector] = useState(null);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [fullscreenSource, setFullscreenSource] = useState(null);

  const [hostProfile, setHostProfile] = useState(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [clientSpecs, setClientSpecs] = useState({
    platform: 'Desktop Station',
    cores: '-',
    gpu: 'WebGL 2',
  });

  const activeDamage = mode === 'demo' ? demoDamage : realDamage;
  const damageRef = useRef(activeDamage);
  const activityRef = useRef(0.35);
  const selectedRef = useRef(selectedSector);
  const pulseQueueRef = useRef([]);
  const lastAlertIdRef = useRef(null);
  const fullscreenLockRef = useRef(false);

  const liveAlerts = useNidsStore((s) => s.alerts);
  const liveStats = useNidsStore((s) => s.stats);

  useEffect(() => {
    damageRef.current = activeDamage;
  }, [activeDamage]);

  useEffect(() => {
    selectedRef.current = selectedSector;
  }, [selectedSector]);

  useEffect(() => {
    fullscreenLockRef.current = isFullscreen;
  }, [isFullscreen]);

  const pps = hostProfile?.live_counters?.packets_per_sec ?? liveStats?.packets_per_sec ?? 0;
  useEffect(() => {
    activityRef.current = Math.min(1.8, 0.35 + Number(pps || 0) / 140);
  }, [pps]);

  // Collect actual local browser hardware details
  useEffect(() => {
    if (typeof navigator === 'undefined') return;
    let gpu = 'WebGL 2';
    try {
      const probe = document.createElement('canvas');
      const gl = probe.getContext('webgl2') || probe.getContext('webgl');
      if (gl) {
        const dbg = gl.getExtension('WEBGL_debug_renderer_info');
        if (dbg) {
          const raw = gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL);
          if (raw) {
            gpu = String(raw).replace(/ANGLE \(([^)]+)\)/, '$1').slice(0, 44);
          }
        }
      }
    } catch {
      // ignore
    }
    setClientSpecs({
      platform: navigator.platform || 'Desktop Web',
      cores: navigator.hardwareConcurrency ? String(navigator.hardwareConcurrency) : '-',
      gpu,
    });
  }, []);

  // Poll real host system profile
  useEffect(() => {
    if (!isActive) return;
    let cancelled = false;
    const pull = async () => {
      try {
        const prof = await fetchSystemProfile();
        if (!cancelled) setHostProfile(prof);
      } catch {
        // keep last snapshot
      }
    };
    void pull();
    const timer = setInterval(pull, 3500);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [isActive]);

  // LIVE Mode ONLY: feed real alerts into realDamage
  useEffect(() => {
    if (!liveAlerts || liveAlerts.length === 0) return;
    const newest = liveAlerts[0];
    if (!newest || newest.id === lastAlertIdRef.current) return;
    lastAlertIdRef.current = newest.id;

    const deltas = mapAttackToDamage(
      newest.attack_family,
      newest.rule_triggered,
      newest.severity
    );
    setRealDamage((prev) => {
      const next = { ...prev };
      for (const [k, v] of Object.entries(deltas)) {
        next[k] = Math.min(100, (next[k] || 0) + v);
        pulseQueueRef.current.push({ sector: k, intensity: 1.0 });
      }
      return next;
    });
  }, [liveAlerts]);

  // LIVE Mode ONLY: listen to live telemetry WS (strictly filters non-real demo events)
  useEffect(() => {
    if (!isActive || typeof WebSocket === 'undefined') return undefined;
    const base = getApiBaseUrl();
    const wsUrl = `${base.replace(/^https:\/\//i, 'wss://').replace(/^http:\/\//i, 'ws://')}/ws/telemetry`;
    let ws = null;
    let closed = false;

    try {
      ws = new WebSocket(wsUrl);
      ws.onopen = () => !closed && setWsConnected(true);
      ws.onclose = () => !closed && setWsConnected(false);
      ws.onerror = () => !closed && setWsConnected(false);
      ws.onmessage = (evt) => {
        if (typeof evt.data !== 'string' || evt.data.length > 65536) return;
        try {
          const msg = JSON.parse(evt.data);
          if ((msg.type === 'telemetry_update' || msg.type === 'telemetry_tick') && Array.isArray(msg.events)) {
            const realBad = msg.events.filter(
              (ev) =>
                !String(ev.id || '').startsWith('demo-') &&
                (ev.action === 'BLOCK' || ev.action === 'WARN')
            );
            if (realBad.length > 0) {
              setRealDamage((prev) => {
                const next = { ...prev };
                for (const ev of realBad.slice(0, 4)) {
                  const d = mapAttackToDamage(
                    ev.ml_prediction,
                    ev.rule_triggered,
                    ev.action === 'BLOCK' ? 'CRITICAL' : 'HIGH'
                  );
                  for (const [k, v] of Object.entries(d)) {
                    next[k] = Math.min(100, (next[k] || 0) + Math.round(v * 0.65));
                    pulseQueueRef.current.push({ sector: k, intensity: 1.0 });
                  }
                }
                return next;
              });
            }
          }
        } catch {
          // ignore
        }
      };
    } catch {
      setWsConnected(false);
    }

    return () => {
      closed = true;
      setWsConnected(false);
      if (ws && ws.readyState < 2) {
        try {
          ws.close();
        } catch {
          // ignore
        }
      }
    };
  }, [isActive]);

  // Handle native fullscreen + Escape key cleanly
  useEffect(() => {
    const onFsChange = () => {
      if (typeof document === 'undefined') return;
      if (!document.fullscreenElement && fullscreenLockRef.current) {
        setIsFullscreen(false);
        setFullscreenSource(null);
      }
    };
    const onKey = (e) => {
      if (e.key === 'Escape' && fullscreenLockRef.current) {
        exitFullscreen();
      }
    };
    document.addEventListener('fullscreenchange', onFsChange);
    window.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('fullscreenchange', onFsChange);
      window.removeEventListener('keydown', onKey);
    };
  }, []);

  const enterFullscreen = (source = 'button') => {
    setIsFullscreen(true);
    setFullscreenSource(source);
    if (
      outerWrapRef.current &&
      typeof outerWrapRef.current.requestFullscreen === 'function' &&
      !document.fullscreenElement
    ) {
      outerWrapRef.current.requestFullscreen().catch(() => {});
    }
  };

  const exitFullscreen = () => {
    setIsFullscreen(false);
    setFullscreenSource(null);
    if (cameraRef.current && controlsRef.current) {
      const dir = cameraRef.current.position.clone().normalize();
      cameraRef.current.position.copy(dir.multiplyScalar(7.6));
      controlsRef.current.update();
    }
    if (typeof document !== 'undefined' && document.fullscreenElement) {
      document.exitFullscreen().catch(() => {});
    }
  };

  // Sculpted PBR Titanium Hardware + Custom GLSL Volumetric Holographic Core
  useEffect(() => {
    const host = canvasHostRef.current;
    if (!host || !isActive) return undefined;

    const w0 = Math.max(320, host.clientWidth || 960);
    const h0 = Math.max(520, host.clientHeight || 660);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x020306);
    scene.fog = new THREE.FogExp2(0x020306, 0.032);

    const camera = new THREE.PerspectiveCamera(42, w0 / h0, 0.1, 100);
    camera.position.set(1.15, 1.55, 7.6);
    cameraRef.current = camera;

    const renderer = new THREE.WebGLRenderer({
      powerPreference: 'high-performance',
      antialias: true,
    });
    renderer.setSize(w0, h0);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.18;
    host.innerHTML = '';
    host.appendChild(renderer.domElement);

    const envTarget = buildStudioEnvironment(renderer);
    scene.environment = envTarget.texture;

    // Dramatic Three-Point Studio + Dynamic Core Lighting
    const ambient = new THREE.AmbientLight(0x0f172a, 0.9);
    scene.add(ambient);

    const keyLight = new THREE.DirectionalLight(0x7dd3fc, 3.2);
    keyLight.position.set(6, 7, 5);
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0xf59e0b, 2.8);
    rimLight.position.set(-7, -3, -4);
    scene.add(rimLight);

    const corePointLight = new THREE.PointLight(0xf59e0b, 6.0, 14, 1.4);
    corePointLight.position.set(0, 0, 0.2);
    scene.add(corePointLight);

    let composer = null;
    let bloomPass = null;
    try {
      composer = new EffectComposer(renderer);
      composer.addPass(new RenderPass(scene, camera));
      bloomPass = new UnrealBloomPass(
        new THREE.Vector2(w0, h0),
        0.48, // crisp restrained bloom instead of neon haze
        0.38,
        0.52
      );
      composer.addPass(bloomPass);
    } catch {
      composer = null;
    }

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.dampingFactor = 0.055;
    controls.enablePan = false;
    controls.minDistance = 2.55;
    controls.maxDistance = 13.0;
    controls.autoRotate = true;
    controls.autoRotateSpeed = 0.32;
    controlsRef.current = controls;

    // Zoom-to-Fullscreen handler
    const onOrbitChange = () => {
      const dist = camera.position.length();
      if (dist < 4.75 && !fullscreenLockRef.current) {
        enterFullscreen('zoom');
      } else if (dist > 8.2 && fullscreenLockRef.current) {
        setIsFullscreen(false);
        setFullscreenSource(null);
        if (typeof document !== 'undefined' && document.fullscreenElement) {
          document.exitFullscreen().catch(() => {});
        }
      }
    };
    controls.addEventListener('change', onOrbitChange);

    const disposableGeos = [];
    const disposableMats = [];
    const disposableTexs = [];
    const regGeo = (g) => {
      disposableGeos.push(g);
      return g;
    };
    const regMat = (m) => {
      disposableMats.push(m);
      return m;
    };
    const regTex = (t) => {
      disposableTexs.push(t);
      return t;
    };

    const maxAniso = renderer.capabilities.getMaxAnisotropy();
    const dialTex = regTex(createEngravedDialTexture(maxAniso));
    const spriteTex = regTex(createGlowSpriteTexture());

    const root = new THREE.Group();
    scene.add(root);

    // Subtle machined obsidian pedestal grid beneath the orb for depth grounding
    const groundRingGeo = regGeo(new THREE.RingGeometry(2.6, 5.2, 96));
    const groundRingMat = regMat(
      new THREE.MeshStandardMaterial({
        color: 0x05080f,
        metalness: 0.88,
        roughness: 0.34,
        transparent: true,
        opacity: 0.7,
        side: THREE.DoubleSide,
      })
    );
    const groundDisc = new THREE.Mesh(groundRingGeo, groundRingMat);
    groundDisc.rotation.x = -Math.PI / 2;
    groundDisc.position.y = -3.85;
    scene.add(groundDisc);

    const groundGrid = new THREE.PolarGridHelper(5.4, 16, 6, 96, 0x1e293b, 0x0b1220);
    groundGrid.position.y = -3.84;
    if (groundGrid.material && !Array.isArray(groundGrid.material)) {
      groundGrid.material.transparent = true;
      groundGrid.material.opacity = 0.45;
      regMat(groundGrid.material);
    }
    regGeo(groundGrid.geometry);
    scene.add(groundGrid);

    const sectorEmissiveBuckets = {
      ingress: [],
      flow: [],
      neural: [],
      app_layer: [],
      firewall: [],
    };
    const sectorShaderUniforms = {
      ingress: [],
      flow: [],
      neural: [],
      app_layer: [],
      firewall: [],
    };
    const clickableMeshes = [];
    const rotators = {};

    const createArmorMaterial = () =>
      regMat(
        new THREE.MeshPhysicalMaterial({
          color: 0x0b1019,
          metalness: 0.92,
          roughness: 0.24,
          clearcoat: 0.82,
          clearcoatRoughness: 0.16,
          envMapIntensity: 1.45,
        })
      );

    const createTrimMaterial = (sectorId, baseHex, baseIntensity = 2.0) => {
      const m = regMat(
        new THREE.MeshStandardMaterial({
          color: baseHex,
          emissive: baseHex,
          emissiveIntensity: baseIntensity,
          metalness: 0.3,
          roughness: 0.2,
          toneMapped: false,
        })
      );
      sectorEmissiveBuckets[sectorId].push({ mat: m, baseIntensity });
      return m;
    };

    const tagClickable = (obj, sectorId) => {
      obj.userData.sectorId = sectorId;
      clickableMeshes.push(obj);
      return obj;
    };

    // =========================================================================
    // SECTOR 01 ('ingress'): Machined Extruded Turbine Shrouds + 72 Vane Blades
    // =========================================================================
    const ingressGrp = new THREE.Group();
    const armorMat01 = createArmorMaterial();
    const trimMat01 = createTrimMaterial('ingress', 0xf59e0b, 1.9);
    const edgeMat01 = createTrimMaterial('ingress', 0xfde68a, 1.6);

    const shroudDefs = [
      { start: 0.18, len: 2.38, z: 0.0, rIn: 3.16, rOut: 3.44, depth: 0.24 },
      { start: 2.98, len: 2.52, z: 0.0, rIn: 3.16, rOut: 3.44, depth: 0.24 },
      { start: 0.72, len: 1.45, z: 0.22, rIn: 3.36, rOut: 3.52, depth: 0.12 },
      { start: 3.85, len: 1.45, z: -0.22, rIn: 3.36, rOut: 3.52, depth: 0.12 },
    ];
    for (const def of shroudDefs) {
      const shroudGeo = regGeo(
        createExtrudedArcShroud(def.rIn, def.rOut, def.start, def.len, def.depth, 0.026)
      );
      const shroud = new THREE.Mesh(shroudGeo, armorMat01);
      shroud.position.z = def.z;
      ingressGrp.add(tagClickable(shroud, 'ingress'));

      // Glowing inlaid optical rails along inner and outer shroud edges
      const innerRailGeo = regGeo(new THREE.TorusGeometry(def.rIn - 0.02, 0.014, 12, 72, def.len));
      const innerRail = new THREE.Mesh(innerRailGeo, trimMat01);
      innerRail.rotation.z = def.start;
      innerRail.position.z = def.z + def.depth * 0.42;
      ingressGrp.add(innerRail);

      const outerRailGeo = regGeo(new THREE.TorusGeometry(def.rOut + 0.015, 0.012, 12, 72, def.len));
      const outerRail = new THREE.Mesh(outerRailGeo, edgeMat01);
      outerRail.rotation.z = def.start;
      outerRail.position.z = def.z - def.depth * 0.42;
      ingressGrp.add(outerRail);
    }

    // 72 Instanced Angled Precision Turbine Vane Fins + 36 Mounting Lugs
    const vaneGeo = regGeo(new THREE.BoxGeometry(0.24, 0.036, 0.26));
    const vaneInst = new THREE.InstancedMesh(vaneGeo, armorMat01, 72);
    const lugGeo = regGeo(new THREE.CylinderGeometry(0.032, 0.032, 0.30, 12));
    lugGeo.rotateX(Math.PI / 2);
    const lugInst = new THREE.InstancedMesh(lugGeo, edgeMat01, 36);
    const dummy = new THREE.Object3D();

    for (let i = 0; i < 72; i += 1) {
      const a = (i / 72) * Math.PI * 2;
      const r = 3.04;
      dummy.position.set(Math.cos(a) * r, Math.sin(a) * r, 0);
      dummy.rotation.set(0.42, 0.0, a);
      dummy.updateMatrix();
      vaneInst.setMatrixAt(i, dummy.matrix);
      if (i % 2 === 0) {
        const li = i / 2;
        dummy.position.set(Math.cos(a) * 3.30, Math.sin(a) * 3.30, 0);
        dummy.rotation.set(0, 0, a);
        dummy.updateMatrix();
        lugInst.setMatrixAt(li, dummy.matrix);
      }
    }
    vaneInst.instanceMatrix.needsUpdate = true;
    lugInst.instanceMatrix.needsUpdate = true;
    ingressGrp.add(tagClickable(vaneInst, 'ingress'));
    ingressGrp.add(lugInst);

    root.add(ingressGrp);
    rotators.ingress = ingressGrp;

    // =========================================================================
    // SECTOR 02 ('flow'): Twin Counter-Rotating Engraved Vernier Gimbal Drums
    // =========================================================================
    const flowGrp = new THREE.Group();
    const armorMat02 = createArmorMaterial();
    const trimMat02 = createTrimMaterial('flow', 0xd97706, 1.85);

    const makeDialShaderMat = (baseHex, speedScale = 1.0) => {
      const uniforms = {
        u_time: { value: 0 },
        u_tex: { value: dialTex },
        u_color: { value: new THREE.Color(baseHex) },
        u_damage: { value: 0 },
        u_speed: { value: speedScale },
      };
      const mat = regMat(
        new THREE.ShaderMaterial({
          uniforms,
          transparent: true,
          depthWrite: false,
          side: THREE.DoubleSide,
          blending: THREE.AdditiveBlending,
          vertexShader: /* glsl */ `
            varying vec2 vUv;
            void main() {
              vUv = uv;
              gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
            }
          `,
          fragmentShader: /* glsl */ `
            precision highp float;
            uniform float u_time;
            uniform sampler2D u_tex;
            uniform vec3 u_color;
            uniform float u_damage;
            uniform float u_speed;
            varying vec2 vUv;
            void main() {
              vec2 scrolledUv = vec2(fract(vUv.x + u_time * 0.025 * u_speed), vUv.y);
              vec4 texel = texture2D(u_tex, scrolledUv);
              float sweep = 0.68 + 0.32 * sin(scrolledUv.x * 18.849 - u_time * 2.2 * u_speed);
              float alive = 1.0 - step(0.999, u_damage);
              float alpha = texel.a * (0.35 + 0.65 * sweep) * mix(1.0, 0.22, step(0.999, u_damage));
              vec3 col = u_color * (1.2 + 0.55 * sweep) * mix(1.0, 0.15, 1.0 - alive);
              gl_FragColor = vec4(col, alpha);
            }
          `,
        })
      );
      sectorShaderUniforms.flow.push(uniforms);
      return mat;
    };

    // Cylindrical 3D Vernier drum bands with crisp engraved markings
    const outerDrumGeo = regGeo(new THREE.CylinderGeometry(2.86, 2.86, 0.36, 96, 1, true));
    outerDrumGeo.rotateX(Math.PI / 2);
    const outerDrum = new THREE.Mesh(outerDrumGeo, makeDialShaderMat('#F59E0B', 1.0));
    outerDrum.rotation.set(-0.26, 0.32, 0);
    flowGrp.add(tagClickable(outerDrum, 'flow'));

    const innerDrumGeo = regGeo(new THREE.CylinderGeometry(2.50, 2.50, 0.24, 96, 1, true));
    innerDrumGeo.rotateX(Math.PI / 2);
    const innerDrum = new THREE.Mesh(innerDrumGeo, makeDialShaderMat('#FBBF24', -1.45));
    innerDrum.rotation.set(0.36, -0.24, 0);
    flowGrp.add(tagClickable(innerDrum, 'flow'));

    // Physical gimbal yokes & caliper brackets giving 3D mechanical depth
    const gimbalFrameGeo = regGeo(new THREE.TorusGeometry(2.68, 0.038, 16, 96));
    const gimbalFrame = new THREE.Mesh(gimbalFrameGeo, armorMat02);
    gimbalFrame.rotation.set(-0.26, 0.32, 0);
    flowGrp.add(tagClickable(gimbalFrame, 'flow'));

    const caliperArcGeo = regGeo(createExtrudedArcShroud(2.54, 2.66, 0.2, 2.1, 0.14, 0.018));
    const caliperA = new THREE.Mesh(caliperArcGeo, armorMat02);
    caliperA.rotation.set(0.36, -0.24, 0);
    flowGrp.add(tagClickable(caliperA, 'flow'));

    const caliperB = new THREE.Mesh(caliperArcGeo, armorMat02);
    caliperB.rotation.set(0.36, -0.24, Math.PI);
    flowGrp.add(tagClickable(caliperB, 'flow'));

    const flowPinGeo = regGeo(new THREE.TorusGeometry(2.51, 0.011, 10, 96));
    const flowPin = new THREE.Mesh(flowPinGeo, trimMat02);
    flowPin.rotation.set(0.36, -0.24, 0);
    flowGrp.add(flowPin);

    root.add(flowGrp);
    rotators.flow = flowGrp;

    // =========================================================================
    // SECTOR 03 ('neural'): Merged 3D TubeGeometry Neural Conduits + Shader Pulses
    // =========================================================================
    const neuralGrp = new THREE.Group();
    const rand = makeRng(4207);
    const tubeGeos = [];
    const neuralCurves = [];
    const forkJunctions = [];

    const numTrunks = 40;
    for (let t = 0; t < numTrunks; t += 1) {
      const baseTheta = (t / numTrunks) * Math.PI * 2 + rand() * 0.14;
      const basePhi = (rand() - 0.5) * 1.18;
      const rStart = 0.64 + rand() * 0.18;
      const rEnd = 2.42 + rand() * 0.42;

      const pts = [];
      const steps = 6;
      for (let s = 0; s <= steps; s += 1) {
        const u = s / steps;
        const r = rStart + (rEnd - rStart) * u;
        const swirl = u * (0.48 + rand() * 0.34) * (t % 2 === 0 ? 1 : -1);
        const theta = baseTheta + swirl + (rand() - 0.5) * 0.2 * u;
        const phi = basePhi + (rand() - 0.5) * 0.36 * u;
        pts.push(
          new THREE.Vector3(
            Math.cos(theta) * Math.cos(phi) * r,
            Math.sin(theta) * Math.cos(phi) * r,
            Math.sin(phi) * r * 0.72
          )
        );
      }
      const curve = new THREE.CatmullRomCurve3(pts);
      neuralCurves.push(curve);
      const trunkGeo = new THREE.TubeGeometry(curve, 26, 0.019, 6, false);
      tubeGeos.push(trunkGeo);

      // 2 secondary curved branches sprouting into outer synaptic zone
      for (let b = 0; b < 2; b += 1) {
        const splitU = 0.35 + rand() * 0.38;
        const anchor = curve.getPoint(splitU);
        forkJunctions.push(anchor.clone());

        let dir = anchor.clone().normalize();
        const subPts = [anchor.clone()];
        for (let k = 1; k <= 3; k += 1) {
          dir = dir
            .clone()
            .add(
              new THREE.Vector3(
                (rand() - 0.5) * 0.72,
                (rand() - 0.5) * 0.72,
                (rand() - 0.5) * 0.55
              )
            )
            .normalize();
          subPts.push(anchor.clone().add(dir.clone().multiplyScalar(0.28 * k)));
        }
        const subCurve = new THREE.CatmullRomCurve3(subPts);
        if (b === 0) neuralCurves.push(subCurve);
        tubeGeos.push(new THREE.TubeGeometry(subCurve, 14, 0.011, 5, false));
      }
    }

    const mergedConduitGeo = regGeo(mergeGeometries(tubeGeos, false));
    for (const tg of tubeGeos) tg.dispose();

    const neuralShaderUniforms = {
      u_time: { value: 0 },
      u_color: { value: new THREE.Color('#F97316') },
      u_edgeColor: { value: new THREE.Color('#FDE68A') },
      u_damage: { value: 0 },
      u_activity: { value: 0.45 },
    };
    sectorShaderUniforms.neural.push(neuralShaderUniforms);

    const conduitMat = regMat(
      new THREE.ShaderMaterial({
        uniforms: neuralShaderUniforms,
        transparent: true,
        depthWrite: false,
        blending: THREE.AdditiveBlending,
        vertexShader: /* glsl */ `
          varying vec2 vUv;
          varying vec3 vNormalDir;
          varying vec3 vViewDir;
          void main() {
            vUv = uv;
            vec4 mvPos = modelViewMatrix * vec4(position, 1.0);
            vNormalDir = normalize(normalMatrix * normal);
            vViewDir = normalize(-mvPos.xyz);
            gl_Position = projectionMatrix * mvPos;
          }
        `,
        fragmentShader: /* glsl */ `
          precision highp float;
          uniform float u_time;
          uniform vec3 u_color;
          uniform vec3 u_edgeColor;
          uniform float u_damage;
          uniform float u_activity;
          varying vec2 vUv;
          varying vec3 vNormalDir;
          varying vec3 vViewDir;
          void main() {
            float fresnel = pow(1.0 - abs(dot(vNormalDir, vViewDir)), 1.6);
            float phase = fract(vUv.x * 2.4 - u_time * (0.45 + u_activity * 0.55));
            float pulse = smoothstep(0.0, 0.14, phase) * smoothstep(0.42, 0.14, phase);
            float destroyed = step(0.999, u_damage);
            vec3 base = mix(u_color * 0.42, u_edgeColor * 1.65, pulse + fresnel * 0.45);
            base = mix(base, vec3(0.04, 0.04, 0.05), destroyed);
            float alpha = mix(0.45 + pulse * 0.55, 0.16, destroyed);
            gl_FragColor = vec4(base, alpha);
          }
        `,
      })
    );
    const conduitMesh = new THREE.Mesh(mergedConduitGeo, conduitMat);
    neuralGrp.add(tagClickable(conduitMesh, 'neural'));

    // 120 Instanced Synaptic Junction Nodes along vascular branches
    const synCount = Math.min(120, forkJunctions.length);
    const synGeo = regGeo(new THREE.OctahedronGeometry(0.032, 0));
    const synMat = createTrimMaterial('neural', 0xfdba74, 2.2);
    const synInst = new THREE.InstancedMesh(synGeo, synMat, synCount);
    for (let i = 0; i < synCount; i += 1) {
      dummy.position.copy(forkJunctions[i]);
      dummy.rotation.set(rand() * 3, rand() * 3, 0);
      dummy.updateMatrix();
      synInst.setMatrixAt(i, dummy.matrix);
    }
    synInst.instanceMatrix.needsUpdate = true;
    neuralGrp.add(tagClickable(synInst, 'neural'));

    // 220 Instanced Travelling Signal Packets gliding smoothly along actual 3D curves
    const sigCount = 220;
    const sigGeo = regGeo(new THREE.SphereGeometry(0.022, 8, 8));
    const sigMat = createTrimMaterial('neural', 0xfef08a, 2.6);
    const sigInst = new THREE.InstancedMesh(sigGeo, sigMat, sigCount);
    const sigMeta = Array.from({ length: sigCount }, (_, i) => ({
      curveIdx: i % neuralCurves.length,
      u: rand(),
      speed: 0.14 + rand() * 0.24,
    }));
    neuralGrp.add(sigInst);

    root.add(neuralGrp);
    rotators.neural = neuralGrp;

    // =========================================================================
    // SECTOR 04 ('app_layer'): GLSL Fresnel Containment Shell + Orbital Gimbal
    // =========================================================================
    const appGrp = new THREE.Group();
    const fieldUniforms = {
      u_time: { value: 0 },
      u_color: { value: new THREE.Color('#38BDF8') },
      u_edgeColor: { value: new THREE.Color('#BAE6FD') },
      u_damage: { value: 0 },
    };
    sectorShaderUniforms.app_layer.push(fieldUniforms);

    const fieldGeo = regGeo(new THREE.IcosahedronGeometry(1.42, 4));
    const fieldMat = regMat(
      new THREE.ShaderMaterial({
        uniforms: fieldUniforms,
        transparent: true,
        depthWrite: false,
        side: THREE.FrontSide,
        blending: THREE.AdditiveBlending,
        vertexShader: /* glsl */ `
          varying vec3 vNormalDir;
          varying vec3 vViewDir;
          varying vec3 vLocalPos;
          void main() {
            vLocalPos = position;
            vec4 mvPos = modelViewMatrix * vec4(position, 1.0);
            vNormalDir = normalize(normalMatrix * normal);
            vViewDir = normalize(-mvPos.xyz);
            gl_Position = projectionMatrix * mvPos;
          }
        `,
        fragmentShader: /* glsl */ `
          precision highp float;
          uniform float u_time;
          uniform vec3 u_color;
          uniform vec3 u_edgeColor;
          uniform float u_damage;
          varying vec3 vNormalDir;
          varying vec3 vViewDir;
          varying vec3 vLocalPos;
          ${SIMPLEX_GLSL}
          void main() {
            float ndotv = clamp(dot(normalize(vNormalDir), normalize(vViewDir)), 0.0, 1.0);
            float fresnel = pow(1.0 - ndotv, 3.1);
            float n = snoise3(vLocalPos * 2.2 + vec3(0.0, u_time * 0.22, u_time * 0.14));
            float scan = 0.72 + 0.28 * sin(vLocalPos.y * 42.0 - u_time * 3.0);
            float destroyed = step(0.999, u_damage);
            float intensity = fresnel * (0.75 + 0.35 * n) * scan;
            vec3 col = mix(u_color, u_edgeColor, fresnel) * mix(1.0, 0.14, destroyed);
            float alpha = clamp(intensity * 0.78, 0.0, 0.75) * mix(1.0, 0.18, destroyed);
            gl_FragColor = vec4(col, alpha);
          }
        `,
      })
    );
    const fieldSphere = new THREE.Mesh(fieldGeo, fieldMat);
    appGrp.add(tagClickable(fieldSphere, 'app_layer'));

    // Inclined Machined Orbital Reticle Rings around outside of core
    const trimMat04 = createTrimMaterial('app_layer', 0x38bdf8, 2.0);
    const armorMat04 = createArmorMaterial();

    const orbitRingConfigs = [
      { r: 3.74, tiltX: 0.62, tiltY: -0.45, tube: 0.018 },
      { r: 2.04, tiltX: -0.58, tiltY: 0.72, tube: 0.016 },
    ];
    for (const cfg of orbitRingConfigs) {
      const armorBandGeo = regGeo(new THREE.TorusGeometry(cfg.r, cfg.tube, 12, 112));
      const armorBand = new THREE.Mesh(armorBandGeo, armorMat04);
      armorBand.rotation.set(cfg.tiltX, cfg.tiltY, 0);
      appGrp.add(tagClickable(armorBand, 'app_layer'));

      const glowArcGeo = regGeo(new THREE.TorusGeometry(cfg.r + 0.025, 0.008, 8, 96, Math.PI * 0.85));
      const glowArcA = new THREE.Mesh(glowArcGeo, trimMat04);
      glowArcA.rotation.set(cfg.tiltX, cfg.tiltY, 0.2);
      appGrp.add(glowArcA);

      const glowArcB = new THREE.Mesh(glowArcGeo, trimMat04);
      glowArcB.rotation.set(cfg.tiltX, cfg.tiltY, Math.PI + 0.2);
      appGrp.add(glowArcB);
    }

    // 8 Laser Axis Sighting Needles
    const needleGeo = regGeo(new THREE.CylinderGeometry(0.004, 0.004, 2.35, 6));
    const needleInst = new THREE.InstancedMesh(needleGeo, trimMat04, 8);
    for (let i = 0; i < 8; i += 1) {
      const a = (i / 8) * Math.PI * 2;
      const dist = 2.65;
      dummy.position.set(Math.cos(a) * dist, Math.sin(a) * dist, 0);
      dummy.rotation.set(0, 0, a + Math.PI / 2);
      dummy.updateMatrix();
      needleInst.setMatrixAt(i, dummy.matrix);
    }
    needleInst.instanceMatrix.needsUpdate = true;
    appGrp.add(needleInst);

    root.add(appGrp);
    rotators.app_layer = appGrp;

    // =========================================================================
    // SECTOR 05 ('firewall'): 12-Blade Mechanical Iris + Simplex Plasma Core
    // =========================================================================
    const fwGrp = new THREE.Group();
    const armorMat05 = createArmorMaterial();
    const trimMat05 = createTrimMaterial('firewall', 0xfbbf24, 2.2);

    const collarGeo = regGeo(createExtrudedArcShroud(0.76, 0.94, 0, Math.PI * 2, 0.16, 0.022));
    const collar = new THREE.Mesh(collarGeo, armorMat05);
    fwGrp.add(tagClickable(collar, 'firewall'));

    const collarGlowGeo = regGeo(new THREE.TorusGeometry(0.75, 0.015, 12, 84));
    const collarGlow = new THREE.Mesh(collarGlowGeo, trimMat05);
    collarGlow.position.z = 0.085;
    fwGrp.add(collarGlow);

    // 12 Articulated Iris Aperture Blades (dynamically close inward under attack!)
    const bladeCount = 12;
    const bladeGeo = regGeo(createIrisBladeGeometry());
    const bladeInst = new THREE.InstancedMesh(bladeGeo, armorMat05, bladeCount);
    const bladeEdgeGeo = regGeo(new THREE.BoxGeometry(0.46, 0.012, 0.038));
    const bladeEdgeInst = new THREE.InstancedMesh(bladeEdgeGeo, trimMat05, bladeCount);
    fwGrp.add(tagClickable(bladeInst, 'firewall'));
    fwGrp.add(bladeEdgeInst);

    // Central Refracting Obsidian Glass Lens + Turbulent Simplex Plasma Core
    const glassGeo = regGeo(new THREE.SphereGeometry(0.56, 36, 36));
    const glassMat = regMat(
      new THREE.MeshPhysicalMaterial({
        color: 0xffffff,
        transmission: 0.92,
        opacity: 1.0,
        transparent: true,
        roughness: 0.06,
        ior: 1.52,
        thickness: 0.9,
        clearcoat: 1.0,
        envMapIntensity: 1.8,
      })
    );
    const glassLens = new THREE.Mesh(glassGeo, glassMat);
    fwGrp.add(tagClickable(glassLens, 'firewall'));

    const coreUniforms = {
      u_time: { value: 0 },
      u_color: { value: new THREE.Color('#FBBF24') },
      u_edgeColor: { value: new THREE.Color('#FEF08A') },
      u_damage: { value: 0 },
    };
    sectorShaderUniforms.firewall.push(coreUniforms);

    const plasmaGeo = regGeo(new THREE.IcosahedronGeometry(0.38, 4));
    const plasmaMat = regMat(
      new THREE.ShaderMaterial({
        uniforms: coreUniforms,
        vertexShader: /* glsl */ `
          varying vec3 vPos;
          varying vec3 vNorm;
          varying vec3 vView;
          void main() {
            vPos = position;
            vec4 mvPos = modelViewMatrix * vec4(position, 1.0);
            vNorm = normalize(normalMatrix * normal);
            vView = normalize(-mvPos.xyz);
            gl_Position = projectionMatrix * mvPos;
          }
        `,
        fragmentShader: /* glsl */ `
          precision highp float;
          uniform float u_time;
          uniform vec3 u_color;
          uniform vec3 u_edgeColor;
          uniform float u_damage;
          varying vec3 vPos;
          varying vec3 vNorm;
          varying vec3 vView;
          ${SIMPLEX_GLSL}
          void main() {
            float n = snoise3(vPos * 4.5 + vec3(u_time * 0.45, -u_time * 0.35, u_time * 0.3));
            float rim = pow(1.0 - abs(dot(vNorm, vView)), 2.2);
            float heat = smoothstep(-0.2, 0.75, n);
            float destroyed = step(0.999, u_damage);
            vec3 col = mix(u_color * 0.65, u_edgeColor * 1.9, heat + rim * 0.65);
            col = mix(col, vec3(0.02, 0.02, 0.03), destroyed);
            gl_FragColor = vec4(col, 1.0);
          }
        `,
      })
    );
    const plasmaCore = new THREE.Mesh(plasmaGeo, plasmaMat);
    fwGrp.add(tagClickable(plasmaCore, 'firewall'));

    root.add(fwGrp);
    rotators.firewall = fwGrp;

    // --- 2,400 Fine Orbital Dust Motes ---
    const pCount = 2400;
    const pPos = new Float32Array(pCount * 3);
    const pCol = new Float32Array(pCount * 3);
    const pMeta = [];
    for (let i = 0; i < pCount; i += 1) {
      const tier = i % 3;
      const rad =
        tier === 0
          ? 3.25 + (rand() - 0.5) * 0.55
          : tier === 1
            ? 2.25 + (rand() - 0.5) * 0.75
            : 0.95 + rand() * 1.15;
      const angle = rand() * Math.PI * 2;
      const phi = (rand() - 0.5) * (tier === 0 ? 0.25 : 1.1);
      const spd = (0.06 + rand() * 0.16) * (i % 2 === 0 ? 1 : -1);
      pMeta.push({ rad, angle, phi, spd, sectorIdx: i % 5 });
      pPos[i * 3] = Math.cos(angle) * Math.cos(phi) * rad;
      pPos[i * 3 + 1] = Math.sin(angle) * Math.cos(phi) * rad;
      pPos[i * 3 + 2] = Math.sin(phi) * rad * 0.65;
    }
    const pGeo = regGeo(new THREE.BufferGeometry());
    pGeo.setAttribute('position', new THREE.BufferAttribute(pPos, 3));
    pGeo.setAttribute('color', new THREE.BufferAttribute(pCol, 3));
    const pMat = regMat(
      new THREE.PointsMaterial({
        size: 0.062,
        map: spriteTex,
        vertexColors: true,
        transparent: true,
        opacity: 0.85,
        blending: THREE.AdditiveBlending,
        depthWrite: false,
      })
    );
    const cloud = new THREE.Points(pGeo, pMat);
    root.add(cloud);

    // Interactive Click / Hover Sector Raycasting (only triggers click when drag distance < 5px)
    const raycaster = new THREE.Raycaster();
    const ptr = new THREE.Vector2();
    let downX = 0;
    let downY = 0;
    const canvasEl = renderer.domElement;

    const pickSector = (clientX, clientY) => {
      const rect = canvasEl.getBoundingClientRect();
      ptr.x = ((clientX - rect.left) / rect.width) * 2 - 1;
      ptr.y = -((clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(ptr, camera);
      const hits = raycaster.intersectObjects(clickableMeshes, false);
      return hits.length > 0 ? hits[0].object.userData?.sectorId || null : null;
    };

    const onPtrDown = (e) => {
      downX = e.clientX;
      downY = e.clientY;
    };
    const onPtrMove = (e) => {
      const hitSec = pickSector(e.clientX, e.clientY);
      canvasEl.style.cursor = hitSec ? 'pointer' : 'grab';
      setHoveredSector(hitSec);
    };
    const onPtrUp = (e) => {
      if (Math.hypot(e.clientX - downX, e.clientY - downY) < 6) {
        const hitSec = pickSector(e.clientX, e.clientY);
        if (hitSec) setSelectedSector(hitSec);
      }
    };
    canvasEl.addEventListener('pointerdown', onPtrDown);
    canvasEl.addEventListener('pointermove', onPtrMove);
    canvasEl.addEventListener('pointerup', onPtrUp);

    const clock = new THREE.Clock();
    const tmpC = new THREE.Color();
    const tmpEdgeC = new THREE.Color();
    const tmpVec = new THREE.Vector3();
    let rafId = 0;

    const animate = () => {
      rafId = requestAnimationFrame(animate);
      const dt = Math.min(0.05, clock.getDelta());
      const elapsed = clock.getElapsedTime();
      const dmgMap = damageRef.current;
      const activity = activityRef.current;
      const curSelected = selectedRef.current;

      let totalDmg = 0;
      for (const sec of SECTORS) {
        const dmg = dmgMap[sec.id] || 0;
        totalDmg += dmg;
        const vis = sectorVisualForDamage(dmg, sec);
        const selBoost = curSelected === sec.id && dmg < 100 ? 0.35 : 0;
        const pulse = dmg > 0 && dmg < 100 ? 0.25 * Math.sin(elapsed * 8.5) : 0;

        tmpC.set(vis.hex);
        tmpEdgeC.set(vis.edgeHex);

        for (const entry of sectorEmissiveBuckets[sec.id]) {
          entry.mat.color.copy(tmpC);
          if (entry.mat.emissive) {
            entry.mat.emissive.copy(tmpC);
            entry.mat.emissiveIntensity =
              dmg >= 100
                ? 0.0
                : Math.max(0.2, entry.baseIntensity * vis.emissiveIntensity + selBoost + pulse);
          }
        }

        for (const u of sectorShaderUniforms[sec.id]) {
          if (u.u_time) u.u_time.value = elapsed;
          if (u.u_color) u.u_color.value.copy(tmpC);
          if (u.u_edgeColor) u.u_edgeColor.value.copy(tmpEdgeC);
          if (u.u_damage) u.u_damage.value = dmg / 100;
          if (u.u_activity) u.u_activity.value = activity;
        }

        const g = rotators[sec.id];
        if (g) {
          const m = vis.rotMult;
          if (sec.id === 'ingress') g.rotation.z += dt * 0.09 * m;
          if (sec.id === 'flow') g.rotation.z -= dt * 0.14 * m;
          if (sec.id === 'neural') {
            g.rotation.z += dt * 0.05 * m;
            g.rotation.y += dt * 0.04 * m;
          }
          if (sec.id === 'app_layer') {
            g.rotation.x += dt * 0.07 * m;
            g.rotation.y -= dt * 0.06 * m;
          }
          if (sec.id === 'firewall') g.rotation.z += dt * 0.18 * m;
        }
      }

      // Dynamic Iris Aperture Blades close tighter as firewall damage mounts
      const fwDmgNorm = Math.min(1, (dmgMap.firewall || 0) / 100);
      const bladeRadius = 0.64 - fwDmgNorm * 0.24;
      const bladeTilt = 0.28 + fwDmgNorm * 0.56;
      for (let i = 0; i < bladeCount; i += 1) {
        const a = (i / bladeCount) * Math.PI * 2;
        dummy.position.set(
          Math.cos(a) * bladeRadius,
          Math.sin(a) * bladeRadius,
          (i % 2 === 0 ? 1 : -1) * 0.018
        );
        dummy.rotation.set(0, 0, a + bladeTilt);
        dummy.updateMatrix();
        bladeInst.setMatrixAt(i, dummy.matrix);

        dummy.position.set(
          Math.cos(a) * (bladeRadius - 0.04),
          Math.sin(a) * (bladeRadius - 0.04),
          (i % 2 === 0 ? 1 : -1) * 0.025
        );
        dummy.rotation.set(0, 0, a + bladeTilt + 0.12);
        dummy.updateMatrix();
        bladeEdgeInst.setMatrixAt(i, dummy.matrix);
      }
      bladeInst.instanceMatrix.needsUpdate = true;
      bladeEdgeInst.instanceMatrix.needsUpdate = true;

      // Dynamic Point Light shifts from warm amber -> crimson -> extinguished black
      const neuralDmg = dmgMap.neural || 0;
      const overallDead = totalDmg >= 500;
      if (overallDead) {
        corePointLight.intensity = 0.2;
        corePointLight.color.set(0x18181b);
      } else if (neuralDmg > 0 || (dmgMap.firewall || 0) > 0) {
        const maxD = Math.max(neuralDmg, dmgMap.firewall || 0);
        const visL = sectorVisualForDamage(maxD, SECTORS[2]);
        corePointLight.color.set(visL.hex);
        corePointLight.intensity = maxD >= 100 ? 0.8 : 7.5;
      } else {
        corePointLight.color.set(0xf59e0b);
        corePointLight.intensity = 6.2;
      }

      // Advance 220 signal packets along actual 3D neural curves
      const sigSpeedMult = neuralDmg >= 100 ? 0.0 : 1.0 + (neuralDmg / 100) * 1.6 + activity * 0.4;
      for (let i = 0; i < sigCount; i += 1) {
        const sm = sigMeta[i];
        sm.u = (sm.u + dt * sm.speed * sigSpeedMult) % 1.0;
        const curve = neuralCurves[sm.curveIdx];
        curve.getPoint(sm.u, tmpVec);
        dummy.position.copy(tmpVec);
        dummy.rotation.set(0, 0, 0);
        const sScale = neuralDmg >= 100 ? 0.25 : 0.8 + 0.45 * Math.sin(sm.u * Math.PI);
        dummy.scale.setScalar(sScale);
        dummy.updateMatrix();
        sigInst.setMatrixAt(i, dummy.matrix);
      }
      sigInst.instanceMatrix.needsUpdate = true;
      dummy.scale.setScalar(1);

      // Update dust motes
      const posAttr = pGeo.getAttribute('position');
      const colAttr = pGeo.getAttribute('color');
      for (let i = 0; i < pCount; i += 1) {
        const m = pMeta[i];
        const sec = SECTORS[m.sectorIdx];
        const dmg = dmgMap[sec.id] || 0;
        const vis = sectorVisualForDamage(dmg, sec);
        m.angle += dt * m.spd * (dmg >= 100 ? 0.04 : 1.0 + (dmg / 100) * 1.25);

        posAttr.setXYZ(
          i,
          Math.cos(m.angle) * Math.cos(m.phi) * m.rad,
          Math.sin(m.angle) * Math.cos(m.phi) * m.rad,
          Math.sin(m.phi) * m.rad * 0.65
        );
        tmpC.set(dmg >= 100 ? '#18181B' : vis.hex);
        const dim = dmg >= 100 ? 0.14 : 0.85;
        colAttr.setXYZ(i, tmpC.r * dim, tmpC.g * dim, tmpC.b * dim);
      }
      posAttr.needsUpdate = true;
      colAttr.needsUpdate = true;

      if (pulseQueueRef.current.length > 0) {
        pulseQueueRef.current.splice(0, 4);
      }

      controls.update();
      if (composer) {
        composer.render();
      } else {
        renderer.render(scene, camera);
      }
    };
    animate();

    const ro = new ResizeObserver(() => {
      if (!host) return;
      const w = Math.max(320, host.clientWidth || 960);
      const h = Math.max(480, host.clientHeight || 660);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      if (composer) composer.setSize(w, h);
      if (bloomPass) bloomPass.setSize(w, h);
    });
    ro.observe(host);

    return () => {
      cancelAnimationFrame(rafId);
      ro.disconnect();
      canvasEl.removeEventListener('pointerdown', onPtrDown);
      canvasEl.removeEventListener('pointermove', onPtrMove);
      canvasEl.removeEventListener('pointerup', onPtrUp);
      controls.removeEventListener('change', onOrbitChange);
      controls.dispose();
      envTarget.dispose();
      for (const g of disposableGeos) g.dispose();
      for (const m of disposableMats) m.dispose();
      for (const t of disposableTexs) t.dispose();
      if (composer && composer.dispose) composer.dispose();
      renderer.dispose();
    };
  }, [isActive]);

  const applyDemoAction = (kind) => {
    if (mode !== 'demo') return;
    setDemoDamage((prev) => {
      const next = { ...prev };
      if (kind === 'syn_flood') {
        next.ingress = Math.min(100, next.ingress + 28);
        next.flow = Math.min(100, next.flow + 16);
      } else if (kind === 'sqli') {
        next.app_layer = Math.min(100, next.app_layer + 32);
        next.firewall = Math.min(100, next.firewall + 14);
      } else if (kind === 'zeroday') {
        next.neural = Math.min(100, next.neural + 30);
        next.firewall = Math.min(100, next.firewall + 12);
      } else if (kind === 'escalate') {
        next[selectedSector] = Math.min(100, (next[selectedSector] || 0) + 35);
      } else if (kind === 'destroy') {
        next[selectedSector] = 100;
      } else if (kind === 'restore') {
        return createEmptyDamage();
      }
      return next;
    });
  };

  const overallIntegrity = useMemo(() => {
    const sum = Object.values(activeDamage).reduce((a, b) => a + b, 0);
    return Math.max(0, Math.round(100 - sum / SECTORS.length));
  }, [activeDamage]);

  const activeSpec = SECTORS.find((s) => s.id === selectedSector) || SECTORS[2];
  const hoveredSpec = hoveredSector ? SECTORS.find((s) => s.id === hoveredSector) : null;
  const activeDmg = activeDamage[activeSpec.id] || 0;
  const activeVis = sectorVisualForDamage(activeDmg, activeSpec);

  const bps = hostProfile?.live_counters?.bytes_per_sec ?? liveStats?.bytes_per_sec ?? 0;
  const mbps = ((bps * 8) / 1_000_000).toFixed(2);
  const flowLen = hostProfile?.live_counters?.flow_window_len ?? 0;
  const flowMax = hostProfile?.pipeline_caps?.flow_deque_max ?? 4000;
  const qLen = hostProfile?.live_counters?.scapy_queue_len ?? 0;
  const qMax = hostProfile?.pipeline_caps?.scapy_queue_max ?? 2000;
  const dedupLen = hostProfile?.live_counters?.dedup_cache_len ?? 0;

  return (
    <div
      ref={outerWrapRef}
      style={
        isFullscreen
          ? {
              position: 'fixed',
              inset: 0,
              zIndex: 9998,
              backgroundColor: '#020306',
              display: 'flex',
              flexDirection: 'column',
              fontFamily: MONO_FONT,
              color: '#F8FAFC',
            }
          : {
              backgroundColor: '#070A10',
              border: '1px solid #1E293B',
              borderRadius: 16,
              overflow: 'hidden',
              fontFamily: MONO_FONT,
              color: '#F8FAFC',
            }
      }
    >
      {/* Clean Header Bar with Strict Real Live vs Demo Mode Lock */}
      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 12,
          padding: '12px 16px',
          backgroundColor: '#090D14',
          borderBottom: '1px solid #1E293B',
        }}
      >
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <span
              style={{
                fontSize: 13,
                fontWeight: 800,
                letterSpacing: '0.05em',
                color: '#F8FAFC',
              }}
            >
              3D Host Security Architecture
            </span>
            <span
              style={{
                fontSize: 11,
                fontWeight: 700,
                padding: '2px 8px',
                borderRadius: 6,
                backgroundColor:
                  mode === 'live'
                    ? 'rgba(16, 185, 129, 0.14)'
                    : 'rgba(245, 158, 11, 0.14)',
                border: `1px solid ${mode === 'live' ? '#059669' : '#B45309'}`,
                color: mode === 'live' ? '#6EE7B7' : '#FCD34D',
              }}
            >
              {mode === 'live' ? 'Real Live Telemetry' : 'Demo Sandbox'}
            </span>
          </div>
          <div style={{ fontSize: 11.5, color: '#94A3B8', marginTop: 3 }}>
            Host <strong style={{ color: '#E2E8F0' }}>{hostProfile?.hostname || 'Local Station'}</strong> ·{' '}
            {hostProfile ? `${hostProfile.os_name} ${hostProfile.os_release} ${hostProfile.architecture}` : clientSpecs.platform}{' '}
            · {hostProfile?.local_ip || '127.0.0.1'} · NIC {hostProfile?.capture_interface || 'auto'}
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <div
            style={{
              display: 'flex',
              padding: 3,
              borderRadius: 8,
              backgroundColor: '#04060A',
              border: '1px solid #1E293B',
            }}
          >
            <button
              type="button"
              onClick={() => setMode('live')}
              style={{
                padding: '6px 12px',
                borderRadius: 6,
                border: 'none',
                cursor: 'pointer',
                fontFamily: MONO_FONT,
                fontSize: 11.5,
                fontWeight: 700,
                backgroundColor: mode === 'live' ? 'rgba(16, 185, 129, 0.2)' : 'transparent',
                color: mode === 'live' ? '#6EE7B7' : '#94A3B8',
              }}
            >
              Real Live Mode
            </button>
            <button
              type="button"
              onClick={() => setMode('demo')}
              style={{
                padding: '6px 12px',
                borderRadius: 6,
                border: 'none',
                cursor: 'pointer',
                fontFamily: MONO_FONT,
                fontSize: 11.5,
                fontWeight: 700,
                backgroundColor: mode === 'demo' ? 'rgba(245, 158, 11, 0.2)' : 'transparent',
                color: mode === 'demo' ? '#FCD34D' : '#94A3B8',
              }}
            >
              Demo Sandbox
            </button>
          </div>

          <button
            type="button"
            onClick={() => (isFullscreen ? exitFullscreen() : enterFullscreen('button'))}
            style={{
              padding: '7px 12px',
              borderRadius: 8,
              cursor: 'pointer',
              fontFamily: MONO_FONT,
              fontSize: 11.5,
              fontWeight: 700,
              backgroundColor: '#0D131F',
              border: '1px solid #334155',
              color: '#67E8F9',
            }}
          >
            {isFullscreen ? 'Exit Fullscreen (Esc)' : 'Fullscreen'}
          </button>
        </div>
      </div>

      {/* Massive Sculpted WebGL Canvas Viewport */}
      <div
        style={{
          position: 'relative',
          width: '100%',
          flex: isFullscreen ? 1 : undefined,
          height: isFullscreen ? 'auto' : 'clamp(560px, 72vh, 760px)',
          backgroundColor: '#020306',
        }}
      >
        <div
          ref={canvasHostRef}
          style={{
            width: '100%',
            height: '100%',
            cursor: 'grab',
          }}
          aria-label="Interactive 3D host security architecture assembly"
        />

        {/* Restrained Minimalist Corner Callouts */}
        <div
          style={{
            position: 'absolute',
            top: 14,
            left: 14,
            pointerEvents: 'none',
            backgroundColor: 'rgba(6, 9, 15, 0.78)',
            border: '1px solid #1E293B',
            borderRadius: 8,
            padding: '8px 12px',
            fontSize: 11,
            color: '#CBD5E1',
          }}
        >
          <div style={{ fontWeight: 700, color: '#F8FAFC' }}>
            {hoveredSpec
              ? `${hoveredSpec.code}: ${hoveredSpec.name}`
              : isFullscreen
                ? `Fullscreen (${fullscreenSource === 'zoom' ? 'zoomed in' : 'manual'}) · Scroll out or Esc`
                : 'Drag to orbit · Click sector · Zoom in for fullscreen'}
          </div>
          <div style={{ color: '#94A3B8', marginTop: 2, fontVariantNumeric: 'tabular-nums' }}>
            {hostProfile?.cpu_cores ?? clientSpecs.cores} cores · {clientSpecs.gpu}
          </div>
        </div>

        <div
          style={{
            position: 'absolute',
            top: 14,
            right: 14,
            pointerEvents: 'none',
            backgroundColor: 'rgba(6, 9, 15, 0.78)',
            border: `1px solid ${overallIntegrity >= 80 ? '#1E293B' : '#991B1B'}`,
            borderRadius: 8,
            padding: '8px 12px',
            textAlign: 'right',
            fontSize: 11,
            fontVariantNumeric: 'tabular-nums',
          }}
        >
          <div style={{ color: '#94A3B8', fontSize: 10 }}>
            {mode === 'demo' ? 'Sandbox Integrity' : 'Host Integrity'}
          </div>
          <div
            style={{
              fontSize: 20,
              fontWeight: 800,
              color:
                overallIntegrity === 0
                  ? '#71717A'
                  : overallIntegrity < 80
                    ? '#FCA5A5'
                    : '#FCD34D',
            }}
          >
            {overallIntegrity}%
          </div>
          <div style={{ fontSize: 10.5, color: wsConnected ? '#6EE7B7' : '#94A3B8' }}>
            {mbps} Mbps · {Math.round(pps)} pkt/s
          </div>
        </div>

        {/* Subtle Status Color Key */}
        <div
          style={{
            position: 'absolute',
            bottom: 14,
            left: '50%',
            transform: 'translateX(-50%)',
            pointerEvents: 'none',
            display: 'flex',
            flexWrap: 'wrap',
            gap: 14,
            backgroundColor: 'rgba(6, 9, 15, 0.78)',
            border: '1px solid #1E293B',
            borderRadius: 8,
            padding: '6px 14px',
            fontSize: 11,
            whiteSpace: 'nowrap',
          }}
        >
          <span style={{ color: '#FCD34D' }}>Nominal: Gold / Cyan</span>
          <span style={{ color: '#FF2A2A' }}>Attack: Red</span>
          <span style={{ color: '#991B1B', fontWeight: 700 }}>Heavy Damage: Dark Crimson</span>
          <span style={{ color: '#71717A' }}>Destroyed: Black</span>
        </div>
      </div>

      {/* Bottom Dock: Hardware Counters + Sector Health + Mode-Gated Sandbox Controls */}
      {!isFullscreen ? (
        <div
          style={{
            padding: 16,
            backgroundColor: '#090D14',
            borderTop: '1px solid #1E293B',
            display: 'flex',
            flexDirection: 'column',
            gap: 14,
          }}
        >
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))',
              gap: 10,
              fontVariantNumeric: 'tabular-nums',
            }}
          >
            {[
              { label: 'Ingestion Rate', value: `${Math.round(pps)} pkt/s`, sub: `${mbps} Mbps wire`, color: '#67E8F9' },
              { label: 'Scapy Ring Queue', value: `${qLen} / ${qMax}`, sub: `${((qLen / qMax) * 100).toFixed(1)}% buffered`, color: '#6EE7B7' },
              { label: '10s Flow Table', value: `${flowLen} / ${flowMax}`, sub: `${hostProfile?.live_counters?.active_flows ?? 0} active flows`, color: '#FCD34D' },
              { label: 'Dedup Cooldown', value: `${dedupLen} / 2048`, sub: '2.5s window cache', color: '#E2E8F0' },
              { label: 'ML + CNN Engine', value: metrics ? `${(metrics.cnn_accuracy * 100).toFixed(1)}%` : 'Ready', sub: `${metrics?.feature_count ?? 45}-dim tensor`, color: '#38BDF8' },
            ].map((item) => (
              <div
                key={item.label}
                style={{
                  backgroundColor: '#05080E',
                  border: '1px solid #1E293B',
                  borderRadius: 10,
                  padding: '9px 12px',
                }}
              >
                <div style={{ fontSize: 10.5, fontWeight: 600, color: '#94A3B8' }}>
                  {item.label}
                </div>
                <div style={{ fontSize: 15, fontWeight: 800, color: item.color, marginTop: 2 }}>
                  {item.value}
                </div>
                <div style={{ fontSize: 11, color: '#94A3B8', marginTop: 1 }}>
                  {item.sub}
                </div>
              </div>
            ))}
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
              gap: 8,
            }}
          >
            {SECTORS.map((sec) => {
              const dmg = activeDamage[sec.id] || 0;
              const vis = sectorVisualForDamage(dmg, sec);
              const isSel = selectedSector === sec.id;
              return (
                <button
                  key={sec.id}
                  type="button"
                  onClick={() => setSelectedSector(sec.id)}
                  style={{
                    textAlign: 'left',
                    cursor: 'pointer',
                    fontFamily: MONO_FONT,
                    padding: '9px 12px',
                    borderRadius: 10,
                    backgroundColor: isSel ? '#0E1524' : '#05080E',
                    border: `1px solid ${isSel ? '#38BDF8' : '#1E293B'}`,
                    borderLeft: `3px solid ${vis.hex}`,
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ fontSize: 10.5, fontWeight: 700, color: '#94A3B8' }}>
                      {sec.code}
                    </span>
                    <span style={{ fontSize: 10.5, fontWeight: 700, color: vis.textHex, fontVariantNumeric: 'tabular-nums' }}>
                      {vis.status} · {100 - dmg}%
                    </span>
                  </div>
                  <div style={{ fontSize: 12.5, fontWeight: 700, color: '#F8FAFC', marginTop: 4 }}>
                    {sec.name}
                  </div>
                  <div style={{ fontSize: 10.5, color: '#94A3B8', marginTop: 2 }}>
                    {sec.role}
                  </div>
                </button>
              );
            })}
          </div>

          {mode === 'demo' ? (
            <div
              style={{
                backgroundColor: 'rgba(245, 158, 11, 0.06)',
                border: '1px solid #78350F',
                borderRadius: 10,
                padding: 12,
                display: 'flex',
                flexWrap: 'wrap',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 10,
              }}
            >
              <div>
                <div style={{ fontSize: 11.5, fontWeight: 700, color: '#FCD34D' }}>
                  Demo Sandbox — Target: {activeSpec.code} ({activeVis.status})
                </div>
                <div style={{ fontSize: 11, color: '#94A3B8', marginTop: 2 }}>
                  Simulate sector degradation (Red -&gt; Dark Crimson -&gt; Black) isolated from live telemetry.
                </div>
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                {[
                  { id: 'syn_flood', label: 'SYN Flood -> NIC', color: '#FCA5A5', bg: 'rgba(239,68,68,0.12)', border: '#991B1B' },
                  { id: 'sqli', label: 'SQLi -> Shell', color: '#FCA5A5', bg: 'rgba(239,68,68,0.12)', border: '#991B1B' },
                  { id: 'zeroday', label: '0-Day -> Neural', color: '#FCA5A5', bg: 'rgba(239,68,68,0.12)', border: '#991B1B' },
                  { id: 'escalate', label: 'Heavy Damage', color: '#FECACA', bg: 'rgba(127,29,29,0.28)', border: '#7F1D1D' },
                  { id: 'destroy', label: 'Destroy Sector', color: '#E4E4E7', bg: '#09090B', border: '#3F3F46' },
                  { id: 'restore', label: 'Restore All', color: '#67E8F9', bg: 'rgba(6,182,212,0.12)', border: '#155E75' },
                ].map((btn) => (
                  <button
                    key={btn.id}
                    type="button"
                    onClick={() => applyDemoAction(btn.id)}
                    style={{
                      padding: '7px 11px',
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
          ) : (
            <div
              style={{
                backgroundColor: '#05080E',
                border: '1px solid #1E293B',
                borderRadius: 10,
                padding: '10px 14px',
                display: 'flex',
                flexWrap: 'wrap',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 10,
              }}
            >
              <span style={{ fontSize: 11.5, color: '#94A3B8' }}>
                <strong style={{ color: '#6EE7B7' }}>Live Mode Locked:</strong> Driven strictly by genuine host telemetry and alerts. Switch to Demo Sandbox to test attack/damage states.
              </span>
              <button
                type="button"
                onClick={() => setMode('demo')}
                style={{
                  padding: '6px 12px',
                  borderRadius: 8,
                  cursor: 'pointer',
                  fontFamily: MONO_FONT,
                  fontSize: 11,
                  fontWeight: 700,
                  backgroundColor: 'rgba(245, 158, 11, 0.1)',
                  border: '1px solid #78350F',
                  color: '#FCD34D',
                }}
              >
                Open Demo Sandbox
              </button>
            </div>
          )}
        </div>
      ) : null}
    </div>
  );
}

export default SystemCore3D;
