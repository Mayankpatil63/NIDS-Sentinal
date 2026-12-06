'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import { EffectComposer } from 'three/examples/jsm/postprocessing/EffectComposer.js';
import { RenderPass } from 'three/examples/jsm/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/examples/jsm/postprocessing/UnrealBloomPass.js';
import { fetchSystemProfile, getApiBaseUrl } from '@/lib/api';
import { useNidsStore } from '@/store/useNidsStore';

const MONO_FONT =
  '"JetBrains Mono", "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';

const SECTORS = [
  {
    id: 'ingress',
    code: 'SEC-01',
    name: 'NIC & Packet Ingress',
    role: 'Outer Turbine Shroud · Scapy BPF Perimeter',
    nominalColor: '#F59E0B',
    nominalEdge: '#FDE68A',
  },
  {
    id: 'flow',
    code: 'SEC-02',
    name: '10s Flow & Caliper Array',
    role: 'Counter-Rotating Arcs · 45-dim NSL-KDD Extractor',
    nominalColor: '#D97706',
    nominalEdge: '#FBBF24',
  },
  {
    id: 'neural',
    code: 'SEC-03',
    name: 'Vascular Neural Core',
    role: 'Inner Branching Network · RF + 1D-CNN + IsoForest',
    nominalColor: '#EA580C',
    nominalEdge: '#FDBA74',
  },
  {
    id: 'app_layer',
    code: 'SEC-04',
    name: 'API & Payload Conduits',
    role: 'Calibrated Telemetry Rings · HTTP/SQLi Guard',
    nominalColor: '#38BDF8',
    nominalEdge: '#BAE6FD',
  },
  {
    id: 'firewall',
    code: 'SEC-05',
    name: 'Central Aperture & Policy',
    role: 'Inner Nucleus & SQLite WAL Enforcement Core',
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
 * - 0       : Nominal Hologram Color (warm gold/amber/cyan matching reference art)
 * - 1..39   : Live Attack Vivid Red (#FF2B2B)
 * - 40..99  : Darkening Crimson Blood (#DC2626 -> #7F1D1D -> #2C0404)
 * - 100     : Destroyed Dead Black (#040406), stalled rotation & dimmed edges
 */
export function sectorVisualForDamage(damageRaw, sectorSpec) {
  const dmg = Math.max(0, Math.min(100, Number(damageRaw) || 0));
  if (dmg >= 100) {
    return {
      hex: '#040406',
      edgeHex: '#18181B',
      textHex: '#A1A1AA',
      status: 'DESTROYED',
      emissiveIntensity: 0.0,
      opacity: 0.25,
      rotMult: 0.0,
    };
  }
  if (dmg <= 0) {
    return {
      hex: sectorSpec?.nominalColor || '#F59E0B',
      edgeHex: sectorSpec?.nominalEdge || '#FDE68A',
      textHex: '#FCD34D',
      status: 'NOMINAL',
      emissiveIntensity: 0.9,
      opacity: 0.92,
      rotMult: 1.0,
    };
  }
  if (dmg < 40) {
    return {
      hex: '#FF2A2A',
      edgeHex: '#FCA5A5',
      textHex: '#FCA5A5',
      status: 'UNDER ATTACK',
      emissiveIntensity: 1.35,
      opacity: 0.96,
      rotMult: 1.35,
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
    emissiveIntensity: 0.85 - k * 0.65,
    opacity: 0.9 - k * 0.3,
    rotMult: Math.max(0.18, 1.0 - k * 0.8),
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

/** Deterministic PRNG so complex neural branches look surgical, never messy noise. */
function makeRng(seed = 1337) {
  let s = seed;
  return () => {
    s = (s * 1664525 + 1013904223) % 4294967296;
    return s / 4294967296;
  };
}

/** Radial soft glow sprite texture so 3D particles render cleanly without square pixels. */
function createGlowSpriteTexture() {
  const size = 64;
  const c = document.createElement('canvas');
  c.width = size;
  c.height = size;
  const g = c.getContext('2d');
  if (g) {
    const grad = g.createRadialGradient(32, 32, 0, 32, 32, 32);
    grad.addColorStop(0, 'rgba(255,255,255,1)');
    grad.addColorStop(0.28, 'rgba(255,255,255,0.8)');
    grad.addColorStop(0.65, 'rgba(255,255,255,0.18)');
    grad.addColorStop(1, 'rgba(255,255,255,0)');
    g.fillStyle = grad;
    g.fillRect(0, 0, size, size);
  }
  const tex = new THREE.CanvasTexture(c);
  tex.needsUpdate = true;
  return tex;
}

export function SystemCore3D({ isActive = true, metrics = null }) {
  const outerWrapRef = useRef(null);
  const canvasHostRef = useRef(null);
  const controlsRef = useRef(null);
  const cameraRef = useRef(null);

  const [mode, setMode] = useState('live'); // 'live' | 'demo'
  const [realDamage, setRealDamage] = useState(createEmptyDamage);
  const [demoDamage, setDemoDamage] = useState(createEmptyDamage);
  const [selectedSector, setSelectedSector] = useState('neural');
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [fullscreenSource, setFullscreenSource] = useState(null); // 'zoom' | 'button' | null

  const [hostProfile, setHostProfile] = useState(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [clientSpecs, setClientSpecs] = useState({
    platform: 'Desktop Station',
    cores: '-',
    gpu: 'WebGL 2',
  });

  const activeDamage = mode === 'demo' ? demoDamage : realDamage;
  const damageRef = useRef(activeDamage);
  const pulseQueueRef = useRef([]);
  const lastAlertIdRef = useRef(null);
  const fullscreenLockRef = useRef(false);

  const liveAlerts = useNidsStore((s) => s.alerts);
  const liveStats = useNidsStore((s) => s.stats);

  useEffect(() => {
    damageRef.current = activeDamage;
  }, [activeDamage]);

  useEffect(() => {
    fullscreenLockRef.current = isFullscreen;
  }, [isFullscreen]);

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

  // LIVE Mode ONLY: listen to live telemetry WS (ignores non-real demo bursts)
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
          if (msg.type === 'telemetry_update' && Array.isArray(msg.events)) {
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
      outerWrapRef.current.requestFullscreen().catch(() => {
        // Fallback CSS fixed viewport handles fullscreen seamlessly
      });
    }
  };

  const exitFullscreen = () => {
    setIsFullscreen(false);
    setFullscreenSource(null);
    if (cameraRef.current && controlsRef.current) {
      const dir = cameraRef.current.position.clone().normalize();
      cameraRef.current.position.copy(dir.multiplyScalar(7.4));
      controlsRef.current.update();
    }
    if (typeof document !== 'undefined' && document.fullscreenElement) {
      document.exitFullscreen().catch(() => {});
    }
  };

  // Intricate Complex 3D Three.js Scene matching Top-Left Corner Neural Gyroscope Art
  useEffect(() => {
    const host = canvasHostRef.current;
    if (!host || !isActive) return undefined;

    const w0 = Math.max(320, host.clientWidth || 960);
    const h0 = Math.max(520, host.clientHeight || 660);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x000103);

    const camera = new THREE.PerspectiveCamera(44, w0 / h0, 0.1, 120);
    camera.position.set(0.4, 1.35, 7.35);
    cameraRef.current = camera;

    const renderer = new THREE.WebGLRenderer({
      powerPreference: 'high-performance',
      antialias: true,
    });
    renderer.setSize(w0, h0);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.25;
    host.innerHTML = '';
    host.appendChild(renderer.domElement);

    let composer = null;
    let bloomPass = null;
    try {
      composer = new EffectComposer(renderer);
      composer.addPass(new RenderPass(scene, camera));
      bloomPass = new UnrealBloomPass(
        new THREE.Vector2(w0, h0),
        0.78,
        0.42,
        0.24
      );
      composer.addPass(bloomPass);
    } catch {
      composer = null;
    }

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.dampingFactor = 0.06;
    controls.enablePan = false;
    controls.minDistance = 2.6;
    controls.maxDistance = 12.8;
    controls.autoRotate = true;
    controls.autoRotateSpeed = 0.42;
    controlsRef.current = controls;

    // Zoom-in triggers Fullscreen; zooming back out from zoom-triggered fullscreen restores inline view
    const onOrbitChange = () => {
      const dist = camera.position.length();
      if (dist < 4.75 && !fullscreenLockRef.current) {
        enterFullscreen('zoom');
      } else if (dist > 8.1 && fullscreenLockRef.current) {
        // Exit only cleanly via zoom-out if zoomed out wide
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

    const spriteTex = regTex(createGlowSpriteTexture());
    const root = new THREE.Group();
    scene.add(root);

    const sectorBuckets = {
      ingress: [],
      flow: [],
      neural: [],
      app_layer: [],
      firewall: [],
    };
    const rotators = {};

    // Helper: create flat segmented mechanical caliper arc band
    function addSegmentedArc(parent, sectorId, rIn, rOut, thetaStart, thetaLen, tiltX, tiltY, zOffset, opacity = 0.85, baseColor = 0xf59e0b) {
      const geo = regGeo(new THREE.RingGeometry(rIn, rOut, 80, 1, thetaStart, thetaLen));
      const mat = regMat(
        new THREE.MeshBasicMaterial({
          color: baseColor,
          side: THREE.DoubleSide,
          transparent: true,
          opacity,
          blending: THREE.AdditiveBlending,
          depthWrite: false,
        })
      );
      const mesh = new THREE.Mesh(geo, mat);
      mesh.rotation.set(tiltX, tiltY, 0);
      mesh.position.z = zOffset;
      parent.add(mesh);
      sectorBuckets[sectorId].push({ mat, baseOpacity: opacity });
    }

    // Helper: calibrated circle hairline with 240 micro precision degree tick marks
    function addCalibratedCircle(parent, sectorId, radius, tickCount, tiltX, tiltY, zOffset, opacity = 0.72, colorHex = 0xfde68a) {
      const pts = [];
      const segs = 128;
      for (let i = 0; i < segs; i += 1) {
        const a0 = (i / segs) * Math.PI * 2;
        const a1 = ((i + 1) / segs) * Math.PI * 2;
        pts.push(
          Math.cos(a0) * radius, Math.sin(a0) * radius, zOffset,
          Math.cos(a1) * radius, Math.sin(a1) * radius, zOffset
        );
      }
      for (let t = 0; t < tickCount; t += 1) {
        const a = (t / tickCount) * Math.PI * 2;
        const major = t % 5 === 0 ? 0.11 : 0.045;
        const r2 = radius + major;
        pts.push(
          Math.cos(a) * radius, Math.sin(a) * radius, zOffset,
          Math.cos(a) * r2, Math.sin(a) * r2, zOffset
        );
      }
      const geo = regGeo(new THREE.BufferGeometry());
      geo.setAttribute('position', new THREE.Float32BufferAttribute(pts, 3));
      const mat = regMat(
        new THREE.LineBasicMaterial({
          color: colorHex,
          transparent: true,
          opacity,
          blending: THREE.AdditiveBlending,
          depthWrite: false,
        })
      );
      const lines = new THREE.LineSegments(geo, mat);
      lines.rotation.set(tiltX, tiltY, 0);
      parent.add(lines);
      sectorBuckets[sectorId].push({ mat, baseOpacity: opacity });
    }

    // --- SECTOR 01 ('ingress'): Outer Stepped Turbine Shroud & Segmented Calipers ---
    const ingressGrp = new THREE.Group();
    addSegmentedArc(ingressGrp, 'ingress', 3.16, 3.38, 0.25, 2.35, 0.14, 0.06, 0.05, 0.92, 0xf59e0b);
    addSegmentedArc(ingressGrp, 'ingress', 3.16, 3.38, 3.05, 2.55, 0.14, 0.06, -0.05, 0.85, 0xfbbf24);
    addSegmentedArc(ingressGrp, 'ingress', 3.42, 3.48, 0.8, 1.9, -0.1, 0.15, 0.14, 0.65, 0xfde68a);
    addSegmentedArc(ingressGrp, 'ingress', 3.42, 3.48, 3.9, 1.85, -0.1, 0.15, -0.14, 0.65, 0xfde68a);
    addCalibratedCircle(ingressGrp, 'ingress', 3.55, 180, 0.08, -0.08, 0, 0.55, 0xfbbf24);
    addCalibratedCircle(ingressGrp, 'ingress', 3.05, 120, 0.14, 0.06, 0.08, 0.68, 0xf59e0b);
    root.add(ingressGrp);
    rotators.ingress = ingressGrp;

    // --- SECTOR 02 ('flow'): Counter-Rotating Gyroscopic Rings & Inner Braces ---
    const flowGrp = new THREE.Group();
    addSegmentedArc(flowGrp, 'flow', 2.66, 2.86, 0.0, 2.1, -0.26, 0.32, 0.16, 0.82, 0xd97706);
    addSegmentedArc(flowGrp, 'flow', 2.66, 2.86, 2.6, 2.9, -0.26, 0.32, -0.16, 0.78, 0xf59e0b);
    addSegmentedArc(flowGrp, 'flow', 2.38, 2.46, 0.5, 4.8, 0.36, -0.24, 0.0, 0.58, 0xfbbf24);
    addCalibratedCircle(flowGrp, 'flow', 2.94, 144, -0.22, 0.25, 0, 0.52, 0xfde68a);
    root.add(flowGrp);
    rotators.flow = flowGrp;

    // --- SECTOR 03 ('neural'): Intricate Curved Multi-Branch Neural Vascular Web inside Orb ---
    const neuralGrp = new THREE.Group();
    const rand = makeRng(4207);
    const branchPositions = [];
    const numTrunks = 58;
    for (let t = 0; t < numTrunks; t += 1) {
      const baseTheta = (t / numTrunks) * Math.PI * 2 + rand() * 0.12;
      const basePhi = (rand() - 0.5) * 1.15;
      const rStart = 0.72 + rand() * 0.25;
      const rEnd = 2.65 + rand() * 0.42;

      const pts = [];
      const steps = 6;
      for (let s = 0; s <= steps; s += 1) {
        const u = s / steps;
        const r = rStart + (rEnd - rStart) * u;
        const swirl = u * (0.45 + rand() * 0.35) * (t % 2 === 0 ? 1 : -1);
        const theta = baseTheta + swirl + (rand() - 0.5) * 0.22 * u;
        const phi = basePhi + (rand() - 0.5) * 0.38 * u;
        pts.push(
          new THREE.Vector3(
            Math.cos(theta) * Math.cos(phi) * r,
            Math.sin(theta) * Math.cos(phi) * r,
            Math.sin(phi) * r * 0.68
          )
        );
      }
      const curve = new THREE.CatmullRomCurve3(pts);
      const sampled = curve.getPoints(28);
      for (let i = 0; i < sampled.length - 1; i += 1) {
        branchPositions.push(
          sampled[i].x, sampled[i].y, sampled[i].z,
          sampled[i + 1].x, sampled[i + 1].y, sampled[i + 1].z
        );
      }

      // Fork 2 secondary capillary tendrils off each main branch for organic depth
      for (let b = 0; b < 2; b += 1) {
        const forkIdx = 10 + Math.floor(rand() * 12);
        const anchor = sampled[forkIdx];
        const forkPts = [anchor.clone()];
        let dir = anchor.clone().normalize();
        for (let k = 1; k <= 4; k += 1) {
          dir = dir
            .clone()
            .add(
              new THREE.Vector3(
                (rand() - 0.5) * 0.65,
                (rand() - 0.5) * 0.65,
                (rand() - 0.5) * 0.45
              )
            )
            .normalize();
          const stepLen = 0.24 * k;
          forkPts.push(anchor.clone().add(dir.clone().multiplyScalar(stepLen)));
        }
        const subCurve = new THREE.CatmullRomCurve3(forkPts);
        const subSampled = subCurve.getPoints(14);
        for (let i = 0; i < subSampled.length - 1; i += 1) {
          branchPositions.push(
            subSampled[i].x, subSampled[i].y, subSampled[i].z,
            subSampled[i + 1].x, subSampled[i + 1].y, subSampled[i + 1].z
          );
        }
      }
    }
    const branchGeo = regGeo(new THREE.BufferGeometry());
    branchGeo.setAttribute(
      'position',
      new THREE.Float32BufferAttribute(branchPositions, 3)
    );
    const branchMat = regMat(
      new THREE.LineBasicMaterial({
        color: 0xea580c,
        transparent: true,
        opacity: 0.72,
        blending: THREE.AdditiveBlending,
        depthWrite: false,
      })
    );
    neuralGrp.add(new THREE.LineSegments(branchGeo, branchMat));
    sectorBuckets.neural.push({ mat: branchMat, baseOpacity: 0.72 });

    // Fine bright copper/gold inner dendritic filament layer
    const innerWireGeo = regGeo(new THREE.WireframeGeometry(new THREE.IcosahedronGeometry(1.18, 2)));
    const innerWireMat = regMat(
      new THREE.LineBasicMaterial({
        color: 0xfdba74,
        transparent: true,
        opacity: 0.32,
        blending: THREE.AdditiveBlending,
        depthWrite: false,
      })
    );
    neuralGrp.add(new THREE.LineSegments(innerWireGeo, innerWireMat));
    sectorBuckets.neural.push({ mat: innerWireMat, baseOpacity: 0.32 });
    root.add(neuralGrp);
    rotators.neural = neuralGrp;

    // --- SECTOR 04 ('app_layer'): Inclined Spatial Calibration Arcs & Ice-Cyan Filaments ---
    const appGrp = new THREE.Group();
    addCalibratedCircle(appGrp, 'app_layer', 3.72, 72, 0.58, -0.45, 0, 0.36, 0x38bdf8);
    addSegmentedArc(appGrp, 'app_layer', 1.88, 1.96, 0.3, 2.2, 0.42, 0.55, 0.22, 0.72, 0x38bdf8);
    addSegmentedArc(appGrp, 'app_layer', 1.88, 1.96, 3.4, 2.2, 0.42, 0.55, -0.22, 0.72, 0x67e8f9);
    // Cross-axis sighting lines matching reference reticles
    const axisPts = [];
    for (let i = 0; i < 8; i += 1) {
      const a = (i / 8) * Math.PI * 2;
      axisPts.push(
        Math.cos(a) * 1.15, Math.sin(a) * 1.15, 0,
        Math.cos(a) * 3.85, Math.sin(a) * 3.85, 0
      );
    }
    const axisGeo = regGeo(new THREE.BufferGeometry());
    axisGeo.setAttribute('position', new THREE.Float32BufferAttribute(axisPts, 3));
    const axisMat = regMat(
      new THREE.LineBasicMaterial({
        color: 0x38bdf8,
        transparent: true,
        opacity: 0.25,
        blending: THREE.AdditiveBlending,
        depthWrite: false,
      })
    );
    appGrp.add(new THREE.LineSegments(axisGeo, axisMat));
    sectorBuckets.app_layer.push({ mat: axisMat, baseOpacity: 0.25 });
    root.add(appGrp);
    rotators.app_layer = appGrp;

    // --- SECTOR 05 ('firewall'): Central Iris Aperture Nucleus ---
    const fwGrp = new THREE.Group();
    addSegmentedArc(fwGrp, 'firewall', 0.62, 0.74, 0.0, 5.2, 0, 0, 0.08, 0.95, 0xfbbf24);
    addSegmentedArc(fwGrp, 'firewall', 0.82, 0.90, 1.1, 4.4, 0.2, -0.2, -0.06, 0.82, 0xfde68a);
    addCalibratedCircle(fwGrp, 'firewall', 1.02, 60, -0.1, 0.15, 0, 0.78, 0xfef08a);
    const nucGeo = regGeo(new THREE.TorusGeometry(0.46, 0.018, 12, 96));
    const nucMat = regMat(
      new THREE.MeshBasicMaterial({
        color: 0xfde68a,
        transparent: true,
        opacity: 0.95,
        blending: THREE.AdditiveBlending,
        depthWrite: false,
      })
    );
    fwGrp.add(new THREE.Mesh(nucGeo, nucMat));
    sectorBuckets.firewall.push({ mat: nucMat, baseOpacity: 0.95 });
    root.add(fwGrp);
    rotators.firewall = fwGrp;

    // --- 3,200 Soft Luminous Orbital Micro-Particles (No ugly square hardware points!) ---
    const pCount = 3200;
    const pPos = new Float32Array(pCount * 3);
    const pCol = new Float32Array(pCount * 3);
    const pMeta = [];
    for (let i = 0; i < pCount; i += 1) {
      const tier = i % 3;
      const rad =
        tier === 0
          ? 3.15 + (rand() - 0.5) * 0.42
          : tier === 1
            ? 2.25 + (rand() - 0.5) * 0.85
            : 0.85 + rand() * 1.15;
      const angle = rand() * Math.PI * 2;
      const phi = (rand() - 0.5) * (tier === 0 ? 0.22 : 1.05);
      const spd = (0.08 + rand() * 0.24) * (i % 2 === 0 ? 1 : -1);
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
        size: 0.085,
        map: spriteTex,
        vertexColors: true,
        transparent: true,
        opacity: 0.9,
        blending: THREE.AdditiveBlending,
        depthWrite: false,
      })
    );
    const cloud = new THREE.Points(pGeo, pMat);
    root.add(cloud);

    const clock = new THREE.Clock();
    const tmpC = new THREE.Color();
    let rafId = 0;

    const animate = () => {
      rafId = requestAnimationFrame(animate);
      const dt = Math.min(0.05, clock.getDelta());
      const elapsed = clock.getElapsedTime();
      const dmgMap = damageRef.current;

      for (const sec of SECTORS) {
        const dmg = dmgMap[sec.id] || 0;
        const vis = sectorVisualForDamage(dmg, sec);
        const pulse = dmg > 0 && dmg < 100 ? 0.14 * Math.sin(elapsed * 9.0) : 0;

        tmpC.set(vis.hex);
        for (const entry of sectorBuckets[sec.id]) {
          entry.mat.color.copy(tmpC);
          entry.mat.opacity =
            dmg >= 100
              ? 0.16
              : Math.min(1, entry.baseOpacity * (0.92 + pulse));
        }

        const g = rotators[sec.id];
        if (g) {
          const m = vis.rotMult;
          if (sec.id === 'ingress') g.rotation.z += dt * 0.11 * m;
          if (sec.id === 'flow') g.rotation.z -= dt * 0.17 * m;
          if (sec.id === 'neural') {
            g.rotation.z += dt * 0.08 * m;
            g.rotation.y += dt * 0.06 * m;
          }
          if (sec.id === 'app_layer') {
            g.rotation.x += dt * 0.09 * m;
            g.rotation.z -= dt * 0.07 * m;
          }
          if (sec.id === 'firewall') g.rotation.z += dt * 0.28 * m;
        }
      }

      // Animate orbital glow particles & tint by sector damage
      const posAttr = pGeo.getAttribute('position');
      const colAttr = pGeo.getAttribute('color');
      for (let i = 0; i < pCount; i += 1) {
        const m = pMeta[i];
        const sec = SECTORS[m.sectorIdx];
        const dmg = dmgMap[sec.id] || 0;
        const vis = sectorVisualForDamage(dmg, sec);
        m.angle += dt * m.spd * (dmg >= 100 ? 0.05 : 1.0 + (dmg / 100) * 1.4);

        posAttr.setXYZ(
          i,
          Math.cos(m.angle) * Math.cos(m.phi) * m.rad,
          Math.sin(m.angle) * Math.cos(m.phi) * m.rad,
          Math.sin(m.phi) * m.rad * 0.65
        );
        tmpC.set(dmg >= 100 ? '#18181B' : vis.hex);
        const dim = dmg >= 100 ? 0.18 : 1.0;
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
      controls.removeEventListener('change', onOrbitChange);
      controls.dispose();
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
  const activeDmg = activeDamage[activeSpec.id] || 0;
  const activeVis = sectorVisualForDamage(activeDmg, activeSpec);

  const pps = hostProfile?.live_counters?.packets_per_sec ?? liveStats?.packets_per_sec ?? 0;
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
              backgroundColor: '#000103',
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
      {/* Top Control Header with Strict LIVE vs DEMO Mode Switcher */}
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
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <span
              style={{
                fontSize: 13,
                fontWeight: 900,
                letterSpacing: '0.06em',
                color: '#F8FAFC',
              }}
            >
              3D HOLOGRAPHIC HOST ARCHITECTURE
            </span>
            <span
              style={{
                fontSize: 11,
                fontWeight: 800,
                padding: '2px 8px',
                borderRadius: 6,
                backgroundColor:
                  mode === 'live'
                    ? 'rgba(16, 185, 129, 0.16)'
                    : 'rgba(245, 158, 11, 0.18)',
                border: `1px solid ${mode === 'live' ? '#059669' : '#D97706'}`,
                color: mode === 'live' ? '#6EE7B7' : '#FCD34D',
              }}
            >
              {mode === 'live'
                ? 'REAL LIVE HOST TELEMETRY'
                : 'DEMO SANDBOX ACTIVE (ISOLATED)'}
            </span>
          </div>
          <div style={{ fontSize: 11.5, color: '#CBD5E1', marginTop: 3 }}>
            HOST: <strong style={{ color: '#FDE68A' }}>{hostProfile?.hostname || 'Local Machine'}</strong> ·{' '}
            {hostProfile ? `${hostProfile.os_name} ${hostProfile.os_release} ${hostProfile.architecture}` : clientSpecs.platform}{' '}
            · IP: {hostProfile?.local_ip || '127.0.0.1'} · NIC: {hostProfile?.capture_interface || 'auto'}
          </div>
        </div>

        {/* Strict Separation Toggle + Fullscreen Trigger */}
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
                fontWeight: 800,
                backgroundColor: mode === 'live' ? 'rgba(16, 185, 129, 0.22)' : 'transparent',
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
                fontWeight: 800,
                backgroundColor: mode === 'demo' ? 'rgba(245, 158, 11, 0.24)' : 'transparent',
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
              fontWeight: 800,
              backgroundColor: '#0F1623',
              border: '1px solid #334155',
              color: '#67E8F9',
            }}
          >
            {isFullscreen ? 'Exit Fullscreen (Esc)' : 'Expand Fullscreen'}
          </button>
        </div>
      </div>

      {/* Massive Edge-to-Edge 3D WebGL Canvas Viewport */}
      <div
        style={{
          position: 'relative',
          width: '100%',
          flex: isFullscreen ? 1 : undefined,
          height: isFullscreen ? 'auto' : 'clamp(560px, 72vh, 760px)',
          backgroundColor: '#000103',
        }}
      >
        <div
          ref={canvasHostRef}
          style={{
            width: '100%',
            height: '100%',
            cursor: 'grab',
          }}
          aria-label="Massive interactive 3D holographic core of user host architecture"
        />

        {/* Minimal Floating Corner HUDs leaving 90%+ clear canvas */}
        <div
          style={{
            position: 'absolute',
            top: 14,
            left: 14,
            pointerEvents: 'none',
            backgroundColor: 'rgba(5, 8, 14, 0.80)',
            border: '1px solid #1E293B',
            borderRadius: 10,
            padding: '8px 12px',
            fontSize: 11,
            color: '#E2E8F0',
          }}
        >
          <div style={{ fontWeight: 800, color: '#FCD34D' }}>
            {isFullscreen
              ? `FULLSCREEN (${fullscreenSource === 'zoom' ? 'ZOOM TRIGGERED' : 'MANUAL'}) · SCROLL OUT OR ESC`
              : 'DRAG TO ORBIT · ZOOM IN FOR FULLSCREEN'}
          </div>
          <div style={{ color: '#CBD5E1', marginTop: 2 }}>
            Cores: {hostProfile?.cpu_cores ?? clientSpecs.cores} · GPU: {clientSpecs.gpu}
          </div>
        </div>

        <div
          style={{
            position: 'absolute',
            top: 14,
            right: 14,
            pointerEvents: 'none',
            backgroundColor: 'rgba(5, 8, 14, 0.80)',
            border: `1px solid ${overallIntegrity >= 80 ? '#0891B2' : '#DC2626'}`,
            borderRadius: 10,
            padding: '8px 12px',
            textAlign: 'right',
            fontSize: 11.5,
          }}
        >
          <div style={{ color: '#94A3B8', fontSize: 10, fontWeight: 700 }}>
            {mode === 'demo' ? 'DEMO INTEGRITY' : 'HOST INTEGRITY'}
          </div>
          <div
            style={{
              fontSize: 20,
              fontWeight: 900,
              color:
                overallIntegrity === 0
                  ? '#A1A1AA'
                  : overallIntegrity < 80
                    ? '#FCA5A5'
                    : '#FCD34D',
            }}
          >
            {overallIntegrity}%
          </div>
          <div style={{ fontSize: 10.5, color: wsConnected ? '#6EE7B7' : '#CBD5E1' }}>
            {mbps} Mbps · {Math.round(pps)} pkt/s
          </div>
        </div>

        <div
          style={{
            position: 'absolute',
            bottom: 14,
            left: 14,
            right: 14,
            pointerEvents: 'none',
            display: 'flex',
            flexWrap: 'wrap',
            gap: 12,
            justifyContent: 'center',
            backgroundColor: 'rgba(5, 8, 14, 0.82)',
            border: '1px solid #1E293B',
            borderRadius: 10,
            padding: '6px 12px',
            fontSize: 11,
          }}
        >
          <span style={{ color: '#FCD34D' }}>■ Gold/Cyan = Nominal</span>
          <span style={{ color: '#FF2A2A', fontWeight: 700 }}>■ Bright Red = Attack Hit</span>
          <span style={{ color: '#991B1B', fontWeight: 800 }}>■ Dark Red = Heavy Damage</span>
          <span style={{ color: '#A1A1AA' }}>■ Pitch Black = Sector Destroyed</span>
        </div>
      </div>

      {/* Bottom Dock: Live NIDS Hardware Counters + Sector Health + Mode-Gated Demo Controls */}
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
          {/* Real NIDS Metrics Row */}
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))',
              gap: 10,
            }}
          >
            {[
              { label: 'INGESTION RATE', value: `${Math.round(pps)} pkt/s`, sub: `${mbps} Mbps wire`, color: '#67E8F9' },
              { label: 'SCAPY RING QUEUE', value: `${qLen} / ${qMax}`, sub: `${((qLen / qMax) * 100).toFixed(1)}% buffered`, color: '#6EE7B7' },
              { label: '10S FLOW TABLE', value: `${flowLen} / ${flowMax}`, sub: `${hostProfile?.live_counters?.active_flows ?? 0} tracked flows`, color: '#FCD34D' },
              { label: 'DEDUP COOLDOWN', value: `${dedupLen} / 2048`, sub: '2.5s key cache', color: '#E2E8F0' },
              { label: 'ML + CNN CORE', value: metrics ? `${(metrics.cnn_accuracy * 100).toFixed(1)}%` : 'READY', sub: `${metrics?.feature_count ?? 45}-dim tensor`, color: '#38BDF8' },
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
                <div style={{ fontSize: 10.5, fontWeight: 700, color: '#94A3B8' }}>
                  {item.label}
                </div>
                <div style={{ fontSize: 15, fontWeight: 900, color: item.color, marginTop: 2 }}>
                  {item.value}
                </div>
                <div style={{ fontSize: 11, color: '#CBD5E1', marginTop: 1 }}>
                  {item.sub}
                </div>
              </div>
            ))}
          </div>

          {/* 5 Subsystem Sectors Strip */}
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
                    backgroundColor: isSel ? '#111827' : '#05080E',
                    border: `1px solid ${isSel ? '#38BDF8' : '#1E293B'}`,
                    borderLeft: `3px solid ${vis.hex}`,
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ fontSize: 10.5, fontWeight: 800, color: '#94A3B8' }}>
                      {sec.code}
                    </span>
                    <span style={{ fontSize: 10.5, fontWeight: 800, color: vis.textHex }}>
                      {vis.status} · {100 - dmg}%
                    </span>
                  </div>
                  <div style={{ fontSize: 12.5, fontWeight: 800, color: '#F8FAFC', marginTop: 4 }}>
                    {sec.name}
                  </div>
                  <div style={{ fontSize: 10.5, color: '#CBD5E1', marginTop: 2 }}>
                    {sec.role}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Mode-Gated Controls: DEMO Sandbox Tools vs LIVE Read-Only Lock Notice */}
          {mode === 'demo' ? (
            <div
              style={{
                backgroundColor: 'rgba(245, 158, 11, 0.08)',
                border: '1px solid rgba(217, 119, 6, 0.45)',
                borderRadius: 12,
                padding: 12,
                display: 'flex',
                flexWrap: 'wrap',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 10,
              }}
            >
              <div>
                <div style={{ fontSize: 11.5, fontWeight: 800, color: '#FCD34D' }}>
                  DEMO DAMAGE SANDBOX — TARGET: {activeSpec.code} ({activeVis.status})
                </div>
                <div style={{ fontSize: 11, color: '#E2E8F0', marginTop: 2 }}>
                  Synthetic triggers test sector Red -&gt; Dark Red -&gt; Black states without touching real alerts.
                </div>
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                {[
                  { id: 'syn_flood', label: 'SYN -> NIC', color: '#FCA5A5', bg: 'rgba(239,68,68,0.16)', border: '#DC2626' },
                  { id: 'sqli', label: 'SQLi -> API', color: '#FCA5A5', bg: 'rgba(239,68,68,0.16)', border: '#DC2626' },
                  { id: 'zeroday', label: '0-Day -> Neural', color: '#FCA5A5', bg: 'rgba(239,68,68,0.16)', border: '#DC2626' },
                  { id: 'escalate', label: 'Heavy Damage', color: '#FECACA', bg: 'rgba(153,27,27,0.35)', border: '#991B1B' },
                  { id: 'destroy', label: 'Destroy Area', color: '#E4E4E7', bg: '#09090B', border: '#52525B' },
                  { id: 'restore', label: 'Restore All', color: '#67E8F9', bg: 'rgba(6,182,212,0.16)', border: '#0891B2' },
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
                      fontSize: 11.5,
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
                borderRadius: 12,
                padding: '10px 14px',
                display: 'flex',
                flexWrap: 'wrap',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 10,
              }}
            >
              <span style={{ fontSize: 12, color: '#CBD5E1' }}>
                <strong style={{ color: '#6EE7B7' }}>Live Mode Locked:</strong> Driven strictly by genuine host packets and detections. Attack simulation controls are hidden to avoid mixing real &amp; demo telemetry.
              </span>
              <button
                type="button"
                onClick={() => setMode('demo')}
                style={{
                  padding: '6px 12px',
                  borderRadius: 8,
                  cursor: 'pointer',
                  fontFamily: MONO_FONT,
                  fontSize: 11.5,
                  fontWeight: 700,
                  backgroundColor: 'rgba(245, 158, 11, 0.14)',
                  border: '1px solid #D97706',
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
