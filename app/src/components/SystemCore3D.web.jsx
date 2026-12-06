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
    role: 'Scapy AsyncSniffer · BPF IPv4 Perimeter',
    triggers: 'SYN_FLOOD / PORT_SCAN',
  },
  {
    id: 'flow',
    code: 'SEC-02',
    name: '10s Flow & Feature Ring',
    role: 'Sliding Window Deque · 45-dim NSL-KDD Tensor',
    triggers: 'ICMP_SWEEP / Flood Burst',
  },
  {
    id: 'neural',
    code: 'SEC-03',
    name: 'ML / DL Neural Core',
    role: 'RF Binary + RF Multi + PyTorch 1D-CNN + IsoForest',
    triggers: 'Zero-Day / U2R Anomaly',
  },
  {
    id: 'app_layer',
    code: 'SEC-04',
    name: 'API & Payload Guard',
    role: 'HTTP / SQLi / R2L Pattern Inspector',
    triggers: 'SQLI_SIGNATURE / R2L',
  },
  {
    id: 'firewall',
    code: 'SEC-05',
    name: 'Correlator & Policy Sink',
    role: '2.5s Dedup · SQLite WAL · Firewall Drop',
    triggers: 'Cascading Intrusions',
  },
];

function createInitialSectorDamage() {
  return {
    ingress: 0,
    flow: 0,
    neural: 0,
    app_layer: 0,
    firewall: 0,
  };
}

/**
 * Compute exact visual color & severity label from sector damage (0..100):
 * - 0       : Luminous Holographic Cyan (#22D3EE)
 * - 1..39   : Live Attack Red (#EF4444)
 * - 40..99  : Progressively Darker Crimson (#DC2626 -> #7F1D1D -> #2E0404)
 * - 100     : Destroyed Dead Black (#050507)
 */
export function sectorVisualForDamage(damageRaw) {
  const dmg = Math.max(0, Math.min(100, Number(damageRaw) || 0));
  if (dmg >= 100) {
    return {
      hex: '#050507',
      edgeHex: '#18181B',
      textHex: '#A1A1AA',
      bgBadge: 'rgba(9, 9, 11, 0.92)',
      borderBadge: '#3F3F46',
      status: 'DESTROYED',
      emissiveIntensity: 0.0,
      opacity: 0.38,
      rotMult: 0.0,
    };
  }
  if (dmg <= 0) {
    return {
      hex: '#22D3EE',
      edgeHex: '#67E8F9',
      textHex: '#67E8F9',
      bgBadge: 'rgba(6, 182, 212, 0.16)',
      borderBadge: 'rgba(34, 211, 238, 0.55)',
      status: 'NOMINAL',
      emissiveIntensity: 0.85,
      opacity: 0.92,
      rotMult: 1.0,
    };
  }
  if (dmg < 40) {
    const t = dmg / 40;
    const r = 239;
    const g = Math.round(68 - t * 24);
    const b = Math.round(68 - t * 24);
    const hex = `#${r.toString(16).padStart(2, '0')}${g.toString(16).padStart(2, '0')}${b.toString(16).padStart(2, '0')}`;
    return {
      hex,
      edgeHex: '#FCA5A5',
      textHex: '#FCA5A5',
      bgBadge: 'rgba(239, 68, 68, 0.22)',
      borderBadge: 'rgba(239, 68, 68, 0.72)',
      status: 'UNDER ATTACK',
      emissiveIntensity: 0.95,
      opacity: 0.94,
      rotMult: 1.25,
    };
  }
  // 40..99: darken progressively from bright red (#DC2626) to deep dark blood (#2B0404)
  const k = (dmg - 40) / 59;
  const r = Math.round(220 - k * 177);
  const g = Math.round(38 - k * 34);
  const b = Math.round(38 - k * 34);
  const hex = `#${r.toString(16).padStart(2, '0')}${g.toString(16).padStart(2, '0')}${b.toString(16).padStart(2, '0')}`;
  return {
    hex,
    edgeHex: hex,
    textHex: k > 0.6 ? '#F87171' : '#FCA5A5',
    bgBadge: `rgba(${r}, ${g}, ${b}, 0.40)`,
    borderBadge: hex,
    status: dmg >= 75 ? 'CRITICAL DAMAGE' : 'HIGH DAMAGE',
    emissiveIntensity: 0.6 - k * 0.45,
    opacity: 0.88 - k * 0.25,
    rotMult: Math.max(0.25, 1.0 - k * 0.7),
  };
}

function mapAttackToDamage(family, rule, severity) {
  const sevMult =
    severity === 'CRITICAL' || severity === 'blocked'
      ? 1.35
      : severity === 'HIGH'
        ? 1.0
        : 0.7;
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

export function SystemCore3D({ isActive = true, metrics = null }) {
  const containerRef = useRef(null);
  const damageRef = useRef(createInitialSectorDamage());
  const selectedSectorRef = useRef('neural');
  const pulseQueueRef = useRef([]);
  const lastAlertIdRef = useRef(null);

  const liveAlerts = useNidsStore((s) => s.alerts);
  const liveStats = useNidsStore((s) => s.stats);

  const [hostProfile, setHostProfile] = useState(null);
  const [sectorDamage, setSectorDamage] = useState(createInitialSectorDamage);
  const [selectedSector, setSelectedSector] = useState('neural');
  const [clientSpecs, setClientSpecs] = useState({
    platform: 'Web Host',
    cores: '-',
    gpu: 'WebGL',
  });
  const [wsConnected, setWsConnected] = useState(false);

  // Sync ref for animation loop
  useEffect(() => {
    damageRef.current = sectorDamage;
  }, [sectorDamage]);

  useEffect(() => {
    selectedSectorRef.current = selectedSector;
  }, [selectedSector]);

  // Collect actual local client runtime metadata
  useEffect(() => {
    if (typeof navigator === 'undefined') return;
    let gpu = 'WebGL 2';
    try {
      const probeCanvas = document.createElement('canvas');
      const gl =
        probeCanvas.getContext('webgl2') || probeCanvas.getContext('webgl');
      if (gl) {
        const dbg = gl.getExtension('WEBGL_debug_renderer_info');
        if (dbg) {
          const raw = gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL);
          if (raw) {
            gpu = String(raw).replace(/ANGLE \(([^)]+)\)/, '$1').slice(0, 42);
          }
        }
      }
    } catch {
      // Fallback safely
    }
    setClientSpecs({
      platform: navigator.platform || 'Desktop Web',
      cores: navigator.hardwareConcurrency ? String(navigator.hardwareConcurrency) : '-',
      gpu,
    });
  }, []);

  // Poll real host system profile from FastAPI
  useEffect(() => {
    if (!isActive) return;
    let cancelled = false;
    const loadProfile = async () => {
      try {
        const prof = await fetchSystemProfile();
        if (!cancelled) setHostProfile(prof);
      } catch {
        // Keep previous snapshot cleanly
      }
    };
    void loadProfile();
    const timer = setInterval(loadProfile, 4000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [isActive]);

  // Apply real-time alerts from Zustand live monitor feed to the Architecture core sectors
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
    setSectorDamage((prev) => {
      const next = { ...prev };
      for (const [k, v] of Object.entries(deltas)) {
        next[k] = Math.min(100, (next[k] || 0) + v);
        pulseQueueRef.current.push({ sector: k, intensity: 1.0 });
      }
      return next;
    });
  }, [liveAlerts]);

  // Subscribe to /ws/telemetry bursts as well
  useEffect(() => {
    if (!isActive || typeof WebSocket === 'undefined') return undefined;
    const base = getApiBaseUrl();
    const wsUrl = `${base.replace(/^https:\/\//i, 'wss://').replace(/^http:\/\//i, 'ws://')}/ws/telemetry`;
    let ws = null;
    let closed = false;

    try {
      ws = new WebSocket(wsUrl);
      ws.onopen = () => {
        if (!closed) setWsConnected(true);
      };
      ws.onclose = () => {
        if (!closed) setWsConnected(false);
      };
      ws.onerror = () => {
        if (!closed) setWsConnected(false);
      };
      ws.onmessage = (evt) => {
        if (typeof evt.data !== 'string' || evt.data.length > 65536) return;
        try {
          const msg = JSON.parse(evt.data);
          if (msg.type === 'telemetry_update' && Array.isArray(msg.events)) {
            const attackEvents = msg.events.filter(
              (ev) => ev.action === 'BLOCK' || ev.action === 'WARN'
            );
            if (attackEvents.length > 0) {
              setSectorDamage((prev) => {
                const next = { ...prev };
                for (const ev of attackEvents.slice(0, 4)) {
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
          // Ignore malformed WS message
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
          // Ignore close error
        }
      }
    };
  }, [isActive]);

  // Build & animate 3D Three.js Holographic Core Sphere + Gyro Rings + Hex Shields
  useEffect(() => {
    const container = containerRef.current;
    if (!container || !isActive) return undefined;

    const width = Math.max(280, container.clientWidth || 560);
    const height = Math.max(360, container.clientHeight || 440);

    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0x020306, 0.045);

    const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 100);
    camera.position.set(0, 1.4, 7.6);

    const renderer = new THREE.WebGLRenderer({
      powerPreference: 'high-performance',
      antialias: true,
      alpha: true,
    });
    renderer.setSize(width, height);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.25;
    container.innerHTML = '';
    container.appendChild(renderer.domElement);

    let composer = null;
    let bloomPass = null;
    try {
      composer = new EffectComposer(renderer);
      composer.addPass(new RenderPass(scene, camera));
      bloomPass = new UnrealBloomPass(
        new THREE.Vector2(width, height),
        0.55,
        0.35,
        0.72
      );
      composer.addPass(bloomPass);
    } catch {
      composer = null;
    }

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.dampingFactor = 0.06;
    controls.enablePan = false;
    controls.minDistance = 4.5;
    controls.maxDistance = 12.5;
    controls.autoRotate = true;
    controls.autoRotateSpeed = 0.55;

    // Subtle spatial lights
    scene.add(new THREE.AmbientLight(0xdbeafe, 0.45));
    const keyLight = new THREE.PointLight(0x22d3ee, 3.2, 24);
    keyLight.position.set(4, 4, 5);
    scene.add(keyLight);
    const rimLight = new THREE.PointLight(0xef4444, 2.0, 24);
    rimLight.position.set(-5, -3, -4);
    scene.add(rimLight);

    const rootGroup = new THREE.Group();
    scene.add(rootGroup);

    const disposableGeos = [];
    const disposableMats = [];
    const sectorMeshes = {
      ingress: [],
      flow: [],
      neural: [],
      app_layer: [],
      firewall: [],
    };
    const ringRotators = {};

    const regGeo = (g) => {
      disposableGeos.push(g);
      return g;
    };
    const regMat = (m) => {
      disposableMats.push(m);
      return m;
    };

    // Helper to build a holographic orbital ring + tick notches + hex nodes
    function buildGyroRing(sectorId, radius, tube, tiltX, tiltY, tiltZ, hexCount) {
      const grp = new THREE.Group();
      grp.rotation.set(tiltX, tiltY, tiltZ);

      const mainGeo = regGeo(new THREE.TorusGeometry(radius, tube, 14, 128));
      const mainMat = regMat(
        new THREE.MeshStandardMaterial({
          color: 0x22d3ee,
          emissive: 0x06b6d4,
          emissiveIntensity: 0.9,
          metalness: 0.7,
          roughness: 0.25,
          transparent: true,
          opacity: 0.9,
        })
      );
      const torus = new THREE.Mesh(mainGeo, mainMat);
      grp.add(torus);
      sectorMeshes[sectorId].push({ mat: mainMat, isEdge: false });

      // Fine outer hairline ring
      const hairGeo = regGeo(new THREE.TorusGeometry(radius + 0.14, 0.008, 8, 96));
      const hairMat = regMat(
        new THREE.MeshBasicMaterial({
          color: 0x67e8f9,
          transparent: true,
          opacity: 0.55,
        })
      );
      grp.add(new THREE.Mesh(hairGeo, hairMat));
      sectorMeshes[sectorId].push({ mat: hairMat, isEdge: true });

      // Hex shield plates mounted evenly along ring perimeter
      const hexGeo = regGeo(new THREE.CircleGeometry(0.14, 6));
      const hexEdgeGeo = regGeo(new THREE.EdgesGeometry(hexGeo));
      for (let i = 0; i < hexCount; i += 1) {
        const angle = (i / hexCount) * Math.PI * 2;
        const hexMat = regMat(
          new THREE.MeshBasicMaterial({
            color: 0x22d3ee,
            transparent: true,
            opacity: 0.25,
            side: THREE.DoubleSide,
          })
        );
        const plate = new THREE.Mesh(hexGeo, hexMat);
        plate.position.set(Math.cos(angle) * radius, Math.sin(angle) * radius, 0);
        plate.lookAt(0, 0, 0);

        const edgeMat = regMat(
          new THREE.LineBasicMaterial({
            color: 0x67e8f9,
            transparent: true,
            opacity: 0.95,
          })
        );
        const wire = new THREE.LineSegments(hexEdgeGeo, edgeMat);
        plate.add(wire);

        grp.add(plate);
        sectorMeshes[sectorId].push({ mat: hexMat, isHexFill: true });
        sectorMeshes[sectorId].push({ mat: edgeMat, isEdge: true });
      }

      rootGroup.add(grp);
      ringRotators[sectorId] = grp;
      return grp;
    }

    // 4 Concentric Gyroscopic Rings matching uploaded hologram architecture
    buildGyroRing('ingress', 2.85, 0.028, Math.PI * 0.42, 0.15, 0.2, 16);
    buildGyroRing('flow', 2.38, 0.022, -Math.PI * 0.32, 0.45, -0.35, 14);
    buildGyroRing('app_layer', 1.92, 0.02, Math.PI * 0.12, -0.6, Math.PI * 0.4, 12);
    buildGyroRing('firewall', 1.56, 0.024, Math.PI * 0.48, 0.0, 0.0, 10);

    // Central Geodesic Neural Core Sphere (Sector 3: 'neural')
    const neuralGrp = new THREE.Group();
    const coreIcoGeo = regGeo(new THREE.IcosahedronGeometry(1.12, 2));
    const coreWireGeo = regGeo(new THREE.WireframeGeometry(coreIcoGeo));
    const coreWireMat = regMat(
      new THREE.LineBasicMaterial({
        color: 0x38bdf8,
        transparent: true,
        opacity: 0.72,
      })
    );
    neuralGrp.add(new THREE.LineSegments(coreWireGeo, coreWireMat));
    sectorMeshes.neural.push({ mat: coreWireMat, isEdge: true });

    const innerSphereGeo = regGeo(new THREE.IcosahedronGeometry(0.68, 1));
    const innerSphereMat = regMat(
      new THREE.MeshStandardMaterial({
        color: 0x0ea5e9,
        emissive: 0x22d3ee,
        emissiveIntensity: 1.0,
        wireframe: true,
        transparent: true,
        opacity: 0.85,
      })
    );
    neuralGrp.add(new THREE.Mesh(innerSphereGeo, innerSphereMat));
    sectorMeshes.neural.push({ mat: innerSphereMat, isEdge: false });

    // Hexagonal neural shield facets floating on core surface
    const coreHexGeo = regGeo(new THREE.CircleGeometry(0.16, 6));
    const coreHexEdge = regGeo(new THREE.EdgesGeometry(coreHexGeo));
    const phi = Math.PI * (3 - Math.sqrt(5));
    for (let i = 0; i < 18; i += 1) {
      const y = 1 - (i / 17) * 2;
      const rAtY = Math.sqrt(Math.max(0, 1 - y * y));
      const theta = phi * i;
      const pos = new THREE.Vector3(
        Math.cos(theta) * rAtY * 1.15,
        y * 1.15,
        Math.sin(theta) * rAtY * 1.15
      );
      const fillMat = regMat(
        new THREE.MeshBasicMaterial({
          color: 0x22d3ee,
          transparent: true,
          opacity: 0.22,
          side: THREE.DoubleSide,
        })
      );
      const plate = new THREE.Mesh(coreHexGeo, fillMat);
      plate.position.copy(pos);
      plate.lookAt(0, 0, 0);

      const lineMat = regMat(
        new THREE.LineBasicMaterial({
          color: 0xa5f3fc,
          transparent: true,
          opacity: 0.9,
        })
      );
      plate.add(new THREE.LineSegments(coreHexEdge, lineMat));
      neuralGrp.add(plate);
      sectorMeshes.neural.push({ mat: fillMat, isHexFill: true });
      sectorMeshes.neural.push({ mat: lineMat, isEdge: true });
    }
    rootGroup.add(neuralGrp);
    ringRotators.neural = neuralGrp;

    // 900 Orbital Data Stream Particles (resembling binary/packet torus cloud)
    const pCount = 900;
    const pPos = new Float32Array(pCount * 3);
    const pColors = new Float32Array(pCount * 3);
    const pMeta = [];
    for (let i = 0; i < pCount; i += 1) {
      const band = i % 3;
      const rad = band === 0 ? 2.85 + (Math.random() - 0.5) * 0.45 : band === 1 ? 2.25 + (Math.random() - 0.5) * 0.4 : 1.55 + (Math.random() - 0.5) * 0.3;
      const angle = Math.random() * Math.PI * 2;
      const tilt = (band - 1) * 0.65 + (Math.random() - 0.5) * 0.16;
      const speed = (0.18 + Math.random() * 0.35) * (band % 2 === 0 ? 1 : -1);
      pMeta.push({ rad, angle, tilt, speed });
      pPos[i * 3] = Math.cos(angle) * rad;
      pPos[i * 3 + 1] = Math.sin(angle) * rad * Math.sin(tilt);
      pPos[i * 3 + 2] = Math.sin(angle) * rad * Math.cos(tilt);
      pColors[i * 3] = 0.13;
      pColors[i * 3 + 1] = 0.83;
      pColors[i * 3 + 2] = 0.93;
    }
    const pGeo = regGeo(new THREE.BufferGeometry());
    pGeo.setAttribute('position', new THREE.BufferAttribute(pPos, 3));
    pGeo.setAttribute('color', new THREE.BufferAttribute(pColors, 3));
    const pMat = regMat(
      new THREE.PointsMaterial({
        size: 0.045,
        vertexColors: true,
        transparent: true,
        opacity: 0.88,
        blending: THREE.AdditiveBlending,
        depthWrite: false,
      })
    );
    const particleCloud = new THREE.Points(pGeo, pMat);
    rootGroup.add(particleCloud);

    const clock = new THREE.Clock();
    const tmpColor = new THREE.Color();
    const tmpEdge = new THREE.Color();
    let rafId = 0;

    const animate = () => {
      rafId = requestAnimationFrame(animate);
      const dt = Math.min(0.05, clock.getDelta());
      const elapsed = clock.getElapsedTime();
      const dmgMap = damageRef.current;

      // Update each sector ring & core material dynamically based on damage (0->100)
      let maxDamage = 0;
      for (const sec of SECTORS) {
        const dmg = dmgMap[sec.id] || 0;
        if (dmg > maxDamage) maxDamage = dmg;
        const vis = sectorVisualForDamage(dmg);
        const flashBoost = dmg > 0 && dmg < 100 ? 0.18 * Math.sin(elapsed * 8.0) : 0;

        tmpColor.set(vis.hex);
        tmpEdge.set(vis.edgeHex);

        for (const item of sectorMeshes[sec.id]) {
          const mat = item.mat;
          if (item.isEdge) {
            mat.color.copy(tmpEdge);
            mat.opacity = dmg >= 100 ? 0.28 : Math.min(1, vis.opacity);
          } else if (item.isHexFill) {
            mat.color.copy(tmpColor);
            mat.opacity = dmg >= 100 ? 0.45 : dmg > 0 ? 0.36 : 0.22;
          } else {
            mat.color.copy(tmpColor);
            if (mat.emissive) {
              mat.emissive.copy(tmpColor);
              mat.emissiveIntensity = Math.max(0, vis.emissiveIntensity + flashBoost);
            }
            mat.opacity = vis.opacity;
          }
        }

        // Rotate rings smoothly when healthy/alerting, stall when destroyed
        const grp = ringRotators[sec.id];
        if (grp) {
          const speedMult = vis.rotMult;
          if (sec.id === 'ingress') grp.rotation.z += dt * 0.22 * speedMult;
          if (sec.id === 'flow') grp.rotation.z -= dt * 0.28 * speedMult;
          if (sec.id === 'app_layer') grp.rotation.x += dt * 0.20 * speedMult;
          if (sec.id === 'firewall') grp.rotation.z += dt * 0.34 * speedMult;
          if (sec.id === 'neural') {
            grp.rotation.y += dt * 0.30 * speedMult;
            grp.rotation.x += dt * 0.10 * speedMult;
          }
        }
      }

      // Dynamic particle ring flow + alert tinting
      const posAttr = pGeo.getAttribute('position');
      const colAttr = pGeo.getAttribute('color');
      const totalDmg =
        (dmgMap.ingress + dmgMap.flow + dmgMap.neural + dmgMap.app_layer + dmgMap.firewall) /
        500;
      for (let i = 0; i < pCount; i += 1) {
        const m = pMeta[i];
        m.angle += dt * m.speed * (1 + totalDmg * 1.4);
        posAttr.setXYZ(
          i,
          Math.cos(m.angle) * m.rad,
          Math.sin(m.angle) * m.rad * Math.sin(m.tilt),
          Math.sin(m.angle) * m.rad * Math.cos(m.tilt)
        );
        // Tint corresponding ring particles red/dark/black if damaged
        const sectorKey = i % 5 === 0 ? 'ingress' : i % 5 === 1 ? 'flow' : i % 5 === 2 ? 'neural' : i % 5 === 3 ? 'app_layer' : 'firewall';
        const v = sectorVisualForDamage(dmgMap[sectorKey] || 0);
        tmpColor.set(v.hex);
        colAttr.setXYZ(i, tmpColor.r, tmpColor.g, tmpColor.b);
      }
      posAttr.needsUpdate = true;
      colAttr.needsUpdate = true;

      // Consume active attack shockwave pulses
      if (pulseQueueRef.current.length > 0) {
        pulseQueueRef.current.splice(0, 4);
        rimLight.intensity = 5.5;
      } else {
        rimLight.intensity += (Math.max(1.2, (maxDamage / 100) * 3.8) - rimLight.intensity) * 0.08;
      }

      controls.update();
      if (composer) {
        composer.render();
      } else {
        renderer.render(scene, camera);
      }
    };
    animate();

    const resizeObserver = new ResizeObserver(() => {
      if (!container) return;
      const w = Math.max(280, container.clientWidth || 560);
      const h = Math.max(360, container.clientHeight || 440);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      if (composer) composer.setSize(w, h);
      if (bloomPass) bloomPass.setSize(w, h);
    });
    resizeObserver.observe(container);

    return () => {
      cancelAnimationFrame(rafId);
      resizeObserver.disconnect();
      controls.dispose();
      for (const g of disposableGeos) g.dispose();
      for (const m of disposableMats) m.dispose();
      if (composer && composer.dispose) composer.dispose();
      renderer.dispose();
    };
  }, [isActive]);

  const applyAttackBurst = (kind) => {
    setSectorDamage((prev) => {
      const next = { ...prev };
      if (kind === 'syn_flood') {
        next.ingress = Math.min(100, next.ingress + 28);
        next.flow = Math.min(100, next.flow + 16);
        pulseQueueRef.current.push({ sector: 'ingress', intensity: 1 });
      } else if (kind === 'sqli') {
        next.app_layer = Math.min(100, next.app_layer + 32);
        next.firewall = Math.min(100, next.firewall + 15);
        pulseQueueRef.current.push({ sector: 'app_layer', intensity: 1 });
      } else if (kind === 'zeroday') {
        next.neural = Math.min(100, next.neural + 30);
        next.firewall = Math.min(100, next.firewall + 12);
        pulseQueueRef.current.push({ sector: 'neural', intensity: 1 });
      } else if (kind === 'escalate') {
        next[selectedSector] = Math.min(100, (next[selectedSector] || 0) + 35);
      } else if (kind === 'destroy') {
        next[selectedSector] = 100;
      } else if (kind === 'restore') {
        return createInitialSectorDamage();
      }
      return next;
    });
  };

  const overallIntegrity = useMemo(() => {
    const totalDmg = Object.values(sectorDamage).reduce((a, b) => a + b, 0);
    return Math.max(0, Math.round(100 - totalDmg / SECTORS.length));
  }, [sectorDamage]);

  const activeSectorSpec =
    SECTORS.find((s) => s.id === selectedSector) || SECTORS[2];
  const activeSectorDmg = sectorDamage[activeSectorSpec.id] || 0;
  const activeSectorVis = sectorVisualForDamage(activeSectorDmg);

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
      style={{
        backgroundColor: 'rgba(6, 9, 17, 0.94)',
        backdropFilter: 'blur(16px)',
        border: '1px solid rgba(148, 163, 184, 0.28)',
        borderTopColor: 'rgba(255, 255, 255, 0.16)',
        borderRadius: 18,
        padding: 18,
        fontFamily: MONO_FONT,
        color: '#F8FAFC',
        boxShadow: '0 24px 60px rgba(0, 0, 0, 0.72)',
      }}
    >
      {/* Top User Host Identity & Live NIDS Telemetry Banner */}
      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 12,
          paddingBottom: 14,
          borderBottom: '1px solid #1E293B',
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
                  overallIntegrity === 0
                    ? '#09090B'
                    : overallIntegrity < 70
                      ? '#EF4444'
                      : '#22D3EE',
                border: '1px solid #67E8F9',
                boxShadow:
                  overallIntegrity < 70 ? '0 0 12px #EF4444' : '0 0 12px #22D3EE',
              }}
            />
            <span style={{ fontSize: 15, fontWeight: 900, letterSpacing: '0.06em' }}>
              3D HOLOGRAPHIC HOST DEFENSE TOPOLOGY
            </span>
          </div>
          <div style={{ fontSize: 12, color: '#CBD5E1', marginTop: 4 }}>
            HOST: <strong style={{ color: '#67E8F9' }}>{hostProfile?.hostname || 'Local Station'}</strong> · OS:{' '}
            {hostProfile ? `${hostProfile.os_name} ${hostProfile.os_release} (${hostProfile.architecture})` : clientSpecs.platform}{' '}
            · IP: <strong style={{ color: '#F8FAFC' }}>{hostProfile?.local_ip || '127.0.0.1'}</strong> · NIC:{' '}
            <strong style={{ color: '#6EE7B7' }}>{hostProfile?.capture_interface || 'auto'}</strong>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span
            style={{
              fontSize: 12,
              fontWeight: 800,
              padding: '5px 12px',
              borderRadius: 999,
              border: `1px solid ${overallIntegrity >= 80 ? 'rgba(34,211,238,0.55)' : 'rgba(239,68,68,0.7)'}`,
              backgroundColor: overallIntegrity >= 80 ? 'rgba(6,182,212,0.16)' : 'rgba(239,68,68,0.2)',
              color: overallIntegrity >= 80 ? '#67E8F9' : '#FCA5A5',
            }}
          >
            SYSTEM INTEGRITY: {overallIntegrity}%
          </span>
          <span
            style={{
              fontSize: 11.5,
              fontWeight: 700,
              padding: '5px 10px',
              borderRadius: 999,
              border: '1px solid #334155',
              backgroundColor: '#070B14',
              color: wsConnected ? '#6EE7B7' : '#CBD5E1',
            }}
          >
            {wsConnected ? 'LIVE WS SENSOR' : 'HOST POLLING ACTIVE'}
          </span>
        </div>
      </div>

      {/* Main Split: 3D Interactive Three.js Sphere (Left) + Real NIDS Stats & Sector Controls (Right) */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))',
          gap: 16,
          marginTop: 16,
          alignItems: 'stretch',
        }}
      >
        {/* Left: True Three.js 3D WebGL Hologram Canvas */}
        <div
          style={{
            position: 'relative',
            minHeight: 430,
            borderRadius: 14,
            border: '1px solid #334155',
            backgroundColor: '#020306',
            overflow: 'hidden',
          }}
        >
          <div
            ref={containerRef}
            style={{ width: '100%', height: 430, cursor: 'grab' }}
            aria-label="Interactive 3D holographic network intrusion core of the user host"
          />

          {/* Corner Live Host Hardware & Damage Legend Overlay */}
          <div
            style={{
              position: 'absolute',
              top: 12,
              left: 12,
              pointerEvents: 'none',
              backgroundColor: 'rgba(4, 7, 14, 0.84)',
              border: '1px solid #334155',
              borderRadius: 10,
              padding: '8px 10px',
              fontSize: 11,
              color: '#E2E8F0',
            }}
          >
            <div style={{ fontWeight: 800, color: '#67E8F9', marginBottom: 3 }}>
              DRAG ORBIT · SCROLL ZOOM
            </div>
            <div>
              CPU: {hostProfile?.cpu_cores ?? clientSpecs.cores} cores · GPU: {clientSpecs.gpu}
            </div>
          </div>

          <div
            style={{
              position: 'absolute',
              bottom: 12,
              left: 12,
              right: 12,
              pointerEvents: 'none',
              display: 'flex',
              flexWrap: 'wrap',
              gap: 8,
              justifyContent: 'space-between',
              backgroundColor: 'rgba(4, 7, 14, 0.86)',
              border: '1px solid #334155',
              borderRadius: 10,
              padding: '7px 10px',
              fontSize: 11,
            }}
          >
            <span style={{ color: '#67E8F9' }}>■ Cyan = Nominal</span>
            <span style={{ color: '#EF4444' }}>■ Red = Under Attack</span>
            <span style={{ color: '#991B1B', fontWeight: 800 }}>■ Dark Red = High Damage</span>
            <span style={{ color: '#A1A1AA' }}>■ Black = Destroyed</span>
          </div>
        </div>

        {/* Right: Sector Damage Status + Real Enterprise NIDS Telemetry Matrix */}
        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'space-between',
            gap: 12,
          }}
        >
          {/* Real NIDS Telemetry Counters */}
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(3, minmax(0, 1fr))',
              gap: 8,
            }}
          >
            {[
              { label: 'LINE RATE', value: `${mbps} Mbps`, sub: `${Math.round(pps)} pkt/s`, color: '#67E8F9' },
              { label: 'SCAPY QUEUE', value: `${qLen}/${qMax}`, sub: `${((qLen / qMax) * 100).toFixed(1)}% fill`, color: '#6EE7B7' },
              { label: '10S FLOW TABLE', value: `${flowLen}/${flowMax}`, sub: `${hostProfile?.live_counters?.active_flows ?? 0} active`, color: '#38BDF8' },
              { label: 'DEDUP CACHE', value: `${dedupLen}/2048`, sub: '2.5s cooldown', color: '#FCD34D' },
              { label: 'RULE EVENTS', value: `${hostProfile?.live_counters?.rule_tracked_events ?? 0}`, sub: 'SYN/Scan/ICMP', color: '#FCA5A5' },
              { label: 'CNN+RF CORE', value: metrics ? `${(metrics.cnn_accuracy * 100).toFixed(1)}%` : 'ARMED', sub: `${metrics?.feature_count ?? 45}-dim tensor`, color: '#D8B4FE' },
            ].map((stat) => (
              <div
                key={stat.label}
                style={{
                  backgroundColor: '#070B14',
                  border: '1px solid #334155',
                  borderRadius: 10,
                  padding: '8px 10px',
                }}
              >
                <div style={{ fontSize: 10, fontWeight: 700, color: '#94A3B8' }}>
                  {stat.label}
                </div>
                <div style={{ fontSize: 14, fontWeight: 900, color: stat.color, marginTop: 2 }}>
                  {stat.value}
                </div>
                <div style={{ fontSize: 10.5, color: '#CBD5E1', marginTop: 1 }}>
                  {stat.sub}
                </div>
              </div>
            ))}
          </div>

          {/* Interactive 5 System Sectors Health & Damage Escalation List */}
          <div
            style={{
              backgroundColor: '#070B14',
              border: '1px solid #334155',
              borderRadius: 12,
              padding: 10,
              display: 'flex',
              flexDirection: 'column',
              gap: 6,
            }}
          >
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                fontSize: 11,
                fontWeight: 800,
                color: '#CBD5E1',
                marginBottom: 2,
              }}
            >
              <span>HOST SUBSYSTEM SECTORS (TAP TO TARGET)</span>
              <span style={{ color: activeSectorVis.textHex }}>
                {activeSectorSpec.code}: {100 - activeSectorDmg}% HP
              </span>
            </div>

            {SECTORS.map((sec) => {
              const dmg = sectorDamage[sec.id] || 0;
              const vis = sectorVisualForDamage(dmg);
              const isSelected = selectedSector === sec.id;
              return (
                <button
                  key={sec.id}
                  type="button"
                  onClick={() => setSelectedSector(sec.id)}
                  style={{
                    textAlign: 'left',
                    cursor: 'pointer',
                    fontFamily: MONO_FONT,
                    padding: '7px 10px',
                    borderRadius: 8,
                    backgroundColor: isSelected ? '#0F172A' : '#0B101D',
                    border: `1px solid ${isSelected ? '#22D3EE' : vis.borderBadge}`,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 8,
                  }}
                >
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <span
                        style={{
                          width: 9,
                          height: 9,
                          borderRadius: 2,
                          backgroundColor: vis.hex,
                          border: `1px solid ${vis.edgeHex}`,
                          flexShrink: 0,
                        }}
                      />
                      <span style={{ fontSize: 12, fontWeight: 800, color: '#F8FAFC' }}>
                        {sec.name}
                      </span>
                    </div>
                    <div style={{ fontSize: 10.5, color: '#94A3B8', marginTop: 2 }}>
                      {sec.role}
                    </div>
                  </div>
                  <div style={{ textAlign: 'right', flexShrink: 0 }}>
                    <div
                      style={{
                        fontSize: 10.5,
                        fontWeight: 800,
                        color: vis.textHex,
                      }}
                    >
                      {vis.status}
                    </div>
                    <div style={{ fontSize: 11, color: '#CBD5E1', fontWeight: 700 }}>
                      {100 - dmg}% HP
                    </div>
                  </div>
                </button>
              );
            })}
          </div>

          {/* Architecture Stress / Attack Damage & Repair Controls */}
          <div
            style={{
              backgroundColor: '#070B14',
              border: '1px solid #334155',
              borderRadius: 12,
              padding: 10,
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
            }}
          >
            <div style={{ fontSize: 11, fontWeight: 800, color: '#CBD5E1' }}>
              LIVE ATTACK DAMAGE &amp; RECOVERY TEST ({activeSectorSpec.code})
            </div>
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(3, minmax(0, 1fr))',
                gap: 6,
              }}
            >
              <button
                type="button"
                onClick={() => applyAttackBurst('syn_flood')}
                style={{
                  padding: '7px 6px',
                  borderRadius: 7,
                  cursor: 'pointer',
                  fontFamily: MONO_FONT,
                  fontSize: 11,
                  fontWeight: 700,
                  backgroundColor: 'rgba(239, 68, 68, 0.16)',
                  border: '1px solid rgba(239, 68, 68, 0.55)',
                  color: '#FCA5A5',
                }}
              >
                SYN -&gt; NIC
              </button>
              <button
                type="button"
                onClick={() => applyAttackBurst('sqli')}
                style={{
                  padding: '7px 6px',
                  borderRadius: 7,
                  cursor: 'pointer',
                  fontFamily: MONO_FONT,
                  fontSize: 11,
                  fontWeight: 700,
                  backgroundColor: 'rgba(239, 68, 68, 0.16)',
                  border: '1px solid rgba(239, 68, 68, 0.55)',
                  color: '#FCA5A5',
                }}
              >
                SQLi -&gt; API
              </button>
              <button
                type="button"
                onClick={() => applyAttackBurst('zeroday')}
                style={{
                  padding: '7px 6px',
                  borderRadius: 7,
                  cursor: 'pointer',
                  fontFamily: MONO_FONT,
                  fontSize: 11,
                  fontWeight: 700,
                  backgroundColor: 'rgba(239, 68, 68, 0.16)',
                  border: '1px solid rgba(239, 68, 68, 0.55)',
                  color: '#FCA5A5',
                }}
              >
                0-Day -&gt; CNN
              </button>
              <button
                type="button"
                onClick={() => applyAttackBurst('escalate')}
                style={{
                  padding: '7px 6px',
                  borderRadius: 7,
                  cursor: 'pointer',
                  fontFamily: MONO_FONT,
                  fontSize: 11,
                  fontWeight: 700,
                  backgroundColor: 'rgba(153, 27, 27, 0.35)',
                  border: '1px solid #B91C1C',
                  color: '#FECACA',
                }}
              >
                Heavy Damage
              </button>
              <button
                type="button"
                onClick={() => applyAttackBurst('destroy')}
                style={{
                  padding: '7px 6px',
                  borderRadius: 7,
                  cursor: 'pointer',
                  fontFamily: MONO_FONT,
                  fontSize: 11,
                  fontWeight: 700,
                  backgroundColor: '#09090B',
                  border: '1px solid #52525B',
                  color: '#E4E4E7',
                }}
              >
                Destroy Sector
              </button>
              <button
                type="button"
                onClick={() => applyAttackBurst('restore')}
                style={{
                  padding: '7px 6px',
                  borderRadius: 7,
                  cursor: 'pointer',
                  fontFamily: MONO_FONT,
                  fontSize: 11,
                  fontWeight: 700,
                  backgroundColor: 'rgba(6, 182, 212, 0.18)',
                  border: '1px solid rgba(34, 211, 238, 0.55)',
                  color: '#67E8F9',
                }}
              >
                Restore All
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default SystemCore3D;
