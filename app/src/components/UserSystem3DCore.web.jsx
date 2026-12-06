'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import { getApiBaseUrl } from '@/lib/api';

const MONO_FONT =
  '"JetBrains Mono", "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';

const STATUS_ART = {
  offline: require('../assets/images/status_offline.jpg'),
  maintenance: require('../assets/images/status_maintenance.jpg'),
  degraded: require('../assets/images/status_degraded.jpg'),
};

const SECTORS = [
  {
    id: 'nic',
    label: 'NIC & Perimeter Ports',
    shortLabel: 'NIC / Ports',
    vector: [0.95, 0.12, 0.28],
    ringIndex: 0,
    attackHint: 'Probe · PORT_SCAN · ICMP_SWEEP',
  },
  {
    id: 'tcp',
    label: 'TCP / SYN Transport',
    shortLabel: 'TCP Stack',
    vector: [0.22, 0.92, 0.32],
    ringIndex: 1,
    attackHint: 'DoS · SYN_FLOOD bursts',
  },
  {
    id: 'auth',
    label: 'Auth & API Gateway',
    shortLabel: 'Auth / API',
    vector: [-0.88, 0.25, 0.4],
    ringIndex: 2,
    attackHint: 'R2L · SQLi · Credential probes',
  },
  {
    id: 'kernel',
    label: 'OS Kernel & Privileges',
    shortLabel: 'Kernel Core',
    vector: [0.05, -0.05, 0.98],
    ringIndex: 3,
    attackHint: 'U2R · Privilege Escalation',
  },
  {
    id: 'storage',
    label: 'Telemetry & SQLite Bus',
    shortLabel: 'Storage Bus',
    vector: [-0.25, -0.9, -0.34],
    ringIndex: 4,
    attackHint: 'Zero-Day Anomalies · Telemetry',
  },
];

function resolveAssetUri(asset) {
  if (!asset) return '';
  if (typeof asset === 'string') return asset;
  if (typeof asset === 'object') {
    if (typeof asset.uri === 'string') return asset.uri;
    if (typeof asset.default === 'string') return asset.default;
  }
  return '';
}

function classifySectorForAlert(alert) {
  const family = String(alert?.attack_family || '').toLowerCase();
  const rule = String(alert?.rule_triggered || '').toLowerCase();
  const summary = String(alert?.summary || '').toLowerCase();

  if (family === 'dos' || rule.includes('syn_flood')) return 'tcp';
  if (family === 'probe' || rule.includes('port_scan') || rule.includes('icmp')) return 'nic';
  if (family === 'r2l' || rule.includes('sqli') || summary.includes('sql') || alert?.dst_port === 22) return 'auth';
  if (family === 'u2r') return 'kernel';
  return 'storage';
}

function damageDeltaForSeverity(sev) {
  switch (sev) {
    case 'CRITICAL':
      return 34;
    case 'HIGH':
      return 22;
    case 'MEDIUM':
      return 14;
    default:
      return 8;
  }
}

/**
 * Exact 4-tier color mapping required by the user:
 * - 0%       -> luminous holographic cyan (#22D3EE)
 * - 1..39%   -> bright live alert red (#FF3B30)
 * - 40..99%  -> progressively darker blood crimson (#DC2626 -> #3A0404)
 * - 100%     -> charred destroyed black (#050507 void with faint fractured edge)
 */
function sectorVisualColor(damage) {
  const d = Math.max(0, Math.min(100, Number(damage) || 0));
  if (d >= 100) {
    return {
      stroke: 'rgba(26, 26, 34, 0.55)',
      fill: 'rgba(2, 2, 3, 0.96)',
      glow: 'rgba(0, 0, 0, 0)',
      badgeBg: 'rgba(10, 10, 14, 0.96)',
      badgeBorder: 'rgba(82, 82, 91, 0.65)',
      badgeText: '#A1A1AA',
      stateLabel: 'DESTROYED',
    };
  }
  if (d <= 0) {
    return {
      stroke: '#22D3EE',
      fill: 'rgba(34, 211, 238, 0.16)',
      glow: 'rgba(34, 211, 238, 0.55)',
      badgeBg: 'rgba(6, 182, 212, 0.16)',
      badgeBorder: 'rgba(34, 211, 238, 0.50)',
      badgeText: '#67E8F9',
      stateLabel: 'HEALTHY',
    };
  }
  if (d < 40) {
    // Live attack — bright active red
    return {
      stroke: '#FF3B30',
      fill: 'rgba(255, 59, 48, 0.28)',
      glow: 'rgba(255, 59, 48, 0.72)',
      badgeBg: 'rgba(239, 68, 68, 0.22)',
      badgeBorder: 'rgba(255, 59, 48, 0.75)',
      badgeText: '#FCA5A5',
      stateLabel: 'UNDER ATTACK',
    };
  }
  // 40..99%: Red gets progressively darker as damage rises toward destruction
  const t = (d - 40) / 59; // 0 -> 1
  const r = Math.round(220 - t * 155); // 220 -> 65
  const g = Math.round(38 - t * 34); // 38 -> 4
  const b = Math.round(38 - t * 34); // 38 -> 4
  const stroke = `rgb(${r}, ${g}, ${b})`;
  const fill = `rgba(${r}, ${g}, ${b}, ${0.32 - t * 0.12})`;
  const glow = `rgba(${r}, ${g}, ${b}, ${0.55 - t * 0.3})`;
  return {
    stroke,
    fill,
    glow,
    badgeBg: `rgba(${r}, ${g}, ${b}, 0.28)`,
    badgeBorder: `rgba(${Math.min(255, r + 30)}, ${g + 12}, ${b + 12}, 0.85)`,
    badgeText: t > 0.6 ? '#FDA4AF' : '#FCA5A5',
    stateLabel: d >= 75 ? 'CRITICAL DAMAGE' : 'HIGH DAMAGE',
  };
}

function createInitialSectors() {
  const map = {};
  for (const s of SECTORS) {
    map[s.id] = {
      ...s,
      damage: 0,
      hits: 0,
      lastAttacker: null,
      lastRule: null,
      lastPulseMs: 0,
      latestAlert: null,
    };
  }
  return map;
}

function buildFibonacciSpherePoints(count) {
  const pts = [];
  const goldenAngle = Math.PI * (3 - Math.sqrt(5));
  for (let i = 0; i < count; i++) {
    const y = 1 - (i / (count - 1)) * 2;
    const radiusAtY = Math.sqrt(Math.max(0, 1 - y * y));
    const theta = goldenAngle * i;
    const x = Math.cos(theta) * radiusAtY;
    const z = Math.sin(theta) * radiusAtY;

    // Assign each 3D lattice point to the closest system sector direction
    let bestSector = SECTORS[0].id;
    let bestDot = -Infinity;
    for (const s of SECTORS) {
      const dot = x * s.vector[0] + y * s.vector[1] + z * s.vector[2];
      if (dot > bestDot) {
        bestDot = dot;
        bestSector = s.id;
      }
    }
    pts.push({ x, y, z, sectorId: bestSector, seed: (i * 0.6180339887) % 1 });
  }
  return pts;
}

const SPHERE_NODES = buildFibonacciSpherePoints(96);

function rotatePoint3D(px, py, pz, rx, ry) {
  // Rotate around Y then X
  const cosY = Math.cos(ry);
  const sinY = Math.sin(ry);
  const x1 = px * cosY + pz * sinY;
  const z1 = -px * sinY + pz * cosY;

  const cosX = Math.cos(rx);
  const sinX = Math.sin(rx);
  const y2 = py * cosX - z1 * sinX;
  const z2 = py * sinX + z1 * cosX;

  return { x: x1, y: y2, z: z2 };
}

export function UserSystem3DCore({
  systemProfile,
  health,
  connectionStatus,
  alerts,
  stats,
  isFocused = true,
  onReconnect,
  onSelectAlert,
}) {
  const canvasRef = useRef(null);
  const cardRef = useRef(null);
  const rotRef = useRef({ rx: 0.28, ry: 0.4, vx: 0, vy: 0.0045, zoom: 1 });
  const dragRef = useRef({ active: false, lastX: 0, lastY: 0 });
  const hitRegionsRef = useRef([]);
  const seenAlertIdsRef = useRef(new Set());
  const sectorsRef = useRef(createInitialSectors());

  const [sectors, setSectors] = useState(() => createInitialSectors());
  const [selectedSectorId, setSelectedSectorId] = useState('nic');
  const [statusOverride, setStatusOverride] = useState('auto'); // auto | live | offline | maintenance | degraded
  const [clientDevice, setClientDevice] = useState({
    browserPlatform: 'Web Workstation',
    cores: 0,
    viewport: '',
  });
  const [reducedMotion, setReducedMotion] = useState(false);

  // Detect browser runtime specs + reduced motion preference cleanly
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const syncMotion = () => setReducedMotion(mq.matches);
    syncMotion();
    mq.addEventListener?.('change', syncMotion);

    setClientDevice({
      browserPlatform:
        (navigator.userAgentData && navigator.userAgentData.platform) ||
        navigator.platform ||
        'Web Client',
      cores: Number(navigator.hardwareConcurrency || 0),
      viewport: `${window.innerWidth}x${window.innerHeight}`,
    });

    return () => mq.removeEventListener?.('change', syncMotion);
  }, []);

  // Derive actual system status from health & WebSocket connection unless preview-overridden
  const liveSystemState = useMemo(() => {
    const hStatus = String(health?.status || '').toLowerCase();
    if (hStatus === 'maintenance') return 'maintenance';
    if (hStatus === 'degraded') return 'degraded';
    if (connectionStatus === 'disconnected' && !health?.status) return 'offline';
    if (health && health.models_loaded === false) return 'degraded';
    if (connectionStatus === 'disconnected') return 'offline';
    return 'live';
  }, [connectionStatus, health]);

  const effectiveState = statusOverride === 'auto' ? liveSystemState : statusOverride;

  // Map incoming real alerts onto user's 3D system sectors (bright red -> darker red -> black)
  useEffect(() => {
    if (!Array.isArray(alerts) || alerts.length === 0) return;

    let changed = false;
    const next = { ...sectorsRef.current };
    const now = Date.now();

    for (const alert of alerts) {
      if (!alert?.id || seenAlertIdsRef.current.has(alert.id)) continue;
      seenAlertIdsRef.current.add(alert.id);
      const secId = classifySectorForAlert(alert);
      const prev = next[secId];
      if (!prev) continue;
      const delta = damageDeltaForSeverity(alert.severity);
      const nextDmg = Math.min(100, prev.damage + delta);
      next[secId] = {
        ...prev,
        damage: nextDmg,
        hits: prev.hits + 1,
        lastAttacker: `${alert.src_ip}:${alert.src_port}`,
        lastRule: alert.rule_triggered || alert.attack_family,
        lastPulseMs: now,
        latestAlert: alert,
      };
      changed = true;
    }

    if (seenAlertIdsRef.current.size > 400) {
      const keep = alerts.slice(0, 150).map(a => a.id);
      seenAlertIdsRef.current = new Set(keep);
    }

    if (changed) {
      sectorsRef.current = next;
      setSectors(next);
    }
  }, [alerts]);

  const applyTestHit = secId => {
    const now = Date.now();
    const prev = sectorsRef.current[secId];
    if (!prev) return;
    const nextDmg = prev.damage >= 100 ? 100 : Math.min(100, prev.damage + 25);
    const updated = {
      ...sectorsRef.current,
      [secId]: {
        ...prev,
        damage: nextDmg,
        hits: prev.hits + 1,
        lastAttacker: 'Visual Stress Probe',
        lastRule: nextDmg >= 100 ? 'SECTOR_DESTROYED' : 'DAMAGE_ESCALATION',
        lastPulseMs: now,
      },
    };
    sectorsRef.current = updated;
    setSectors(updated);
  };

  const restoreSector = secId => {
    const prev = sectorsRef.current[secId];
    if (!prev) return;
    const updated = {
      ...sectorsRef.current,
      [secId]: {
        ...prev,
        damage: 0,
        hits: 0,
        lastAttacker: null,
        lastRule: null,
        lastPulseMs: 0,
      },
    };
    sectorsRef.current = updated;
    setSectors(updated);
  };

  const restoreAllSectors = () => {
    const fresh = createInitialSectors();
    sectorsRef.current = fresh;
    setSectors(fresh);
  };

  // Interactive 3D perspective card tilt on outer container
  const handleCardPointerMove = e => {
    if (reducedMotion || !cardRef.current || dragRef.current.active) return;
    const rect = cardRef.current.getBoundingClientRect();
    const nx = (e.clientX - rect.left) / Math.max(1, rect.width) - 0.5;
    const ny = (e.clientY - rect.top) / Math.max(1, rect.height) - 0.5;
    cardRef.current.style.transform = `perspective(1200px) rotateX(${(-ny * 3.5).toFixed(2)}deg) rotateY(${(nx * 3.5).toFixed(2)}deg)`;
  };

  const handleCardPointerLeave = () => {
    if (!cardRef.current) return;
    cardRef.current.style.transform = 'perspective(1200px) rotateX(0deg) rotateY(0deg)';
  };

  // 60FPS 3D Holographic Sphere Canvas Renderer
  useEffect(() => {
    if (!isFocused || effectiveState !== 'live') return undefined;
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const ctx = canvas.getContext('2d');
    if (!ctx) return undefined;

    let rafId = 0;

    const renderFrame = () => {
      rafId = requestAnimationFrame(renderFrame);
      const rect = canvas.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const targetW = Math.max(1, Math.floor(rect.width * dpr));
      const targetH = Math.max(1, Math.floor(rect.height * dpr));
      if (canvas.width !== targetW || canvas.height !== targetH) {
        canvas.width = targetW;
        canvas.height = targetH;
      }

      const w = rect.width;
      const h = rect.height;
      const cx = w * 0.5;
      const cy = h * 0.5;
      const baseRadius = Math.min(w, h) * 0.36 * rotRef.current.zoom;
      const focal = Math.min(w, h) * 1.45;
      const now = Date.now();
      const tSec = now * 0.001;

      if (!dragRef.current.active && !reducedMotion) {
        rotRef.current.ry += rotRef.current.vy;
        rotRef.current.rx += rotRef.current.vx;
        rotRef.current.vx *= 0.92;
      }

      const rx = rotRef.current.rx;
      const ry = rotRef.current.ry;
      const secState = sectorsRef.current;

      ctx.save();
      ctx.scale(dpr, dpr);
      ctx.clearRect(0, 0, w, h);

      // Deep space pitch-black void vignette behind the holographic core
      const bgGrad = ctx.createRadialGradient(cx, cy, baseRadius * 0.1, cx, cy, baseRadius * 1.55);
      const kernelDmg = secState.kernel?.damage ?? 0;
      const coreTint =
        kernelDmg >= 100
          ? 'rgba(8, 8, 12, 0.45)'
          : kernelDmg > 0
            ? 'rgba(185, 28, 28, 0.18)'
            : 'rgba(6, 182, 212, 0.14)';
      bgGrad.addColorStop(0, coreTint);
      bgGrad.addColorStop(0.55, 'rgba(3, 7, 16, 0.35)');
      bgGrad.addColorStop(1, 'rgba(2, 3, 6, 0)');
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, w, h);

      // Draw outer concentric orbital gyroscope rings colored by each sector's live health
      const ringConfigs = [
        { sectorId: 'nic', radiusMul: 1.24, tiltX: 1.18, tiltZ: 0.15, segments: 90, tickMarks: true },
        { sectorId: 'tcp', radiusMul: 1.12, tiltX: 0.65, tiltZ: -0.58, segments: 72, tickMarks: true },
        { sectorId: 'auth', radiusMul: 0.96, tiltX: -0.45, tiltZ: 0.72, segments: 64, tickMarks: false },
        { sectorId: 'storage', radiusMul: 0.82, tiltX: 1.42, tiltZ: -0.24, segments: 56, tickMarks: false },
        { sectorId: 'kernel', radiusMul: 0.52, tiltX: 0.25, tiltZ: 0.35, segments: 44, tickMarks: false },
      ];

      for (const [ringIdx, ring] of ringConfigs.entries()) {
        const sObj = secState[ring.sectorId];
        const vis = sectorVisualColor(sObj?.damage ?? 0);
        const isDestroyed = (sObj?.damage ?? 0) >= 100;
        const pulseAge = (now - (sObj?.lastPulseMs || 0)) / 1000;
        const pulseBoost = pulseAge >= 0 && pulseAge < 1.8 ? Math.sin((1 - pulseAge / 1.8) * Math.PI) : 0;

        const rRing = baseRadius * (ring.radiusMul + pulseBoost * 0.04);
        const phaseShift = tSec * (ringIdx % 2 === 0 ? 0.38 : -0.31);

        ctx.save();
        ctx.strokeStyle = vis.stroke;
        ctx.lineWidth = isDestroyed ? 1 : (sObj?.damage > 0 ? 2.2 : 1.5);
        if (!isDestroyed && !reducedMotion) {
          ctx.shadowBlur = sObj?.damage > 0 ? 12 + pulseBoost * 10 : 8;
          ctx.shadowColor = vis.glow;
        }

        const step = (Math.PI * 2) / ring.segments;
        for (let i = 0; i < ring.segments; i++) {
          // Leave cyber arc gaps so it matches the segmented J.A.R.V.I.S. orbital sphere look
          if (isDestroyed && i % 3 === 0) continue;
          if (!isDestroyed && (i % 15 === 0 || i % 15 === 1)) continue;

          const a0 = i * step + phaseShift;
          const a1 = (i + 0.82) * step + phaseShift;

          // Local ring plane rotated in 3D space
          const localToWorld = a => {
            const lx = Math.cos(a) * rRing;
            const ly = Math.sin(a) * rRing * Math.cos(ring.tiltX);
            const lz = Math.sin(a) * rRing * Math.sin(ring.tiltX);
            // Z tilt
            const tx = lx * Math.cos(ring.tiltZ) - ly * Math.sin(ring.tiltZ);
            const ty = lx * Math.sin(ring.tiltZ) + ly * Math.cos(ring.tiltZ);
            const rotated = rotatePoint3D(tx, ty, lz, rx, ry);
            const scale = focal / Math.max(120, focal + rotated.z);
            return { x: cx + rotated.x * scale, y: cy + rotated.y * scale, z: rotated.z, scale };
          };

          const p0 = localToWorld(a0);
          const p1 = localToWorld(a1);
          const depthAlpha = Math.max(0.18, Math.min(1, 0.65 - p0.z / (baseRadius * 2.2)));

          ctx.globalAlpha = isDestroyed ? 0.32 : depthAlpha;
          ctx.beginPath();
          ctx.moveTo(p0.x, p0.y);
          ctx.lineTo(p1.x, p1.y);
          ctx.stroke();

          if (ring.tickMarks && i % 3 === 0 && !isDestroyed) {
            const pOuter = localToWorld(a0);
            const tickScale = 1.045;
            ctx.beginPath();
            ctx.moveTo(pOuter.x, pOuter.y);
            ctx.lineTo(
              cx + (pOuter.x - cx) * tickScale,
              cy + (pOuter.y - cy) * tickScale
            );
            ctx.stroke();
          }
        }
        ctx.restore();
      }

      // Project Fibonacci sphere hex lattice points back-to-front (painter's depth sort)
      const projected = SPHERE_NODES.map((pt, idx) => {
        const sObj = secState[pt.sectorId];
        const dmg = sObj?.damage ?? 0;
        const pulseAge = (now - (sObj?.lastPulseMs || 0)) / 1000;
        const jitter =
          dmg > 0 && dmg < 100 && pulseAge < 1.5 && !reducedMotion
            ? Math.sin(tSec * 28 + idx) * 0.03
            : 0;
        const rad = baseRadius * (0.78 + jitter);
        const rPt = rotatePoint3D(pt.x * rad, pt.y * rad, pt.z * rad, rx, ry);
        const scale = focal / Math.max(120, focal + rPt.z);
        return {
          x: cx + rPt.x * scale,
          y: cy + rPt.y * scale,
          z: rPt.z,
          scale,
          sectorId: pt.sectorId,
          damage: dmg,
        };
      }).sort((a, b) => b.z - a.z);

      // Connect nearby hex lattice edges on front/back hemisphere
      ctx.save();
      ctx.lineWidth = 0.85;
      for (let i = 0; i < projected.length; i += 2) {
        const a = projected[i];
        const b = projected[(i + 5) % projected.length];
        const dist = Math.hypot(a.x - b.x, a.y - b.y);
        if (dist > baseRadius * 0.55) continue;
        const avgDmg = (a.damage + b.damage) * 0.5;
        const vis = sectorVisualColor(avgDmg);
        ctx.globalAlpha = avgDmg >= 100 ? 0.16 : Math.max(0.12, Math.min(0.45, 0.35 - a.z / (baseRadius * 2.5)));
        ctx.strokeStyle = vis.stroke;
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);
        ctx.stroke();
      }
      ctx.restore();

      // Draw luminous hexagonal cells matching uploaded reference sphere
      for (const node of projected) {
        const vis = sectorVisualColor(node.damage);
        const isDestroyed = node.damage >= 100;
        const depthAlpha = isDestroyed
          ? 0.45
          : Math.max(0.22, Math.min(0.98, 0.72 - node.z / (baseRadius * 2)));
        const rHex = Math.max(3.2, 6.2 * node.scale);

        ctx.save();
        ctx.globalAlpha = depthAlpha;
        ctx.beginPath();
        for (let side = 0; side < 6; side++) {
          const ang = (Math.PI / 3) * side + 0.3;
          const vx = node.x + Math.cos(ang) * rHex;
          const vy = node.y + Math.sin(ang) * rHex;
          if (side === 0) ctx.moveTo(vx, vy);
          else ctx.lineTo(vx, vy);
        }
        ctx.closePath();
        ctx.fillStyle = vis.fill;
        ctx.fill();
        ctx.strokeStyle = vis.stroke;
        ctx.lineWidth = isDestroyed ? 0.8 : node.damage > 0 ? 1.5 : 1.1;
        ctx.stroke();
        ctx.restore();
      }

      // Draw interactive 3D sector anchor hotspots & record clickable 2D bounds
      const hitRegions = [];
      for (const sDef of SECTORS) {
        const sObj = secState[sDef.id];
        const dmg = sObj?.damage ?? 0;
        const vis = sectorVisualColor(dmg);
        const isDestroyed = dmg >= 100;
        const rad = baseRadius * (sDef.id === 'kernel' ? 0.38 : 0.92);
        const rotated = rotatePoint3D(
          sDef.vector[0] * rad,
          sDef.vector[1] * rad,
          sDef.vector[2] * rad,
          rx,
          ry
        );
        const scale = focal / Math.max(120, focal + rotated.z);
        const sx = cx + rotated.x * scale;
        const sy = cy + rotated.y * scale;
        const isSelected = selectedSectorId === sDef.id;

        hitRegions.push({ id: sDef.id, x: sx, y: sy, r: 22 });

        ctx.save();
        // Outer target lock ring
        ctx.beginPath();
        ctx.arc(sx, sy, isSelected ? 13 : 9, 0, Math.PI * 2);
        ctx.fillStyle = isDestroyed ? '#020203' : vis.badgeBg;
        ctx.fill();
        ctx.strokeStyle = isSelected ? '#F8FAFC' : vis.stroke;
        ctx.lineWidth = isSelected ? 2 : 1.4;
        if (!isDestroyed && !reducedMotion) {
          ctx.shadowBlur = dmg > 0 ? 14 : 9;
          ctx.shadowColor = vis.glow;
        }
        ctx.stroke();

        // Inner dot
        ctx.beginPath();
        ctx.arc(sx, sy, 3.2, 0, Math.PI * 2);
        ctx.fillStyle = isDestroyed ? '#3F3F46' : vis.stroke;
        ctx.fill();

        // Clean floating callout tag beside front-ish nodes
        if (rotated.z < baseRadius * 0.48 || isSelected) {
          ctx.font = `700 10.5px ${MONO_FONT}`;
          const label = isDestroyed
            ? `${sDef.shortLabel} [BLACK]`
            : dmg > 0
              ? `${sDef.shortLabel} [${dmg}%]`
              : sDef.shortLabel;
          const tw = ctx.measureText(label).width;
          const bx = sx + 14;
          const by = sy - 10;
          ctx.fillStyle = 'rgba(4, 7, 13, 0.88)';
          ctx.strokeStyle = isSelected ? '#22D3EE' : vis.stroke;
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.roundRect(bx, by, tw + 12, 20, 6);
          ctx.fill();
          ctx.stroke();

          ctx.fillStyle = isDestroyed ? '#A1A1AA' : vis.badgeText;
          ctx.fillText(label, bx + 6, by + 13.5);
        }
        ctx.restore();
      }

      hitRegionsRef.current = hitRegions;
      ctx.restore();
    };

    rafId = requestAnimationFrame(renderFrame);
    return () => cancelAnimationFrame(rafId);
  }, [effectiveState, isFocused, reducedMotion, selectedSectorId]);

  const handleCanvasPointerDown = e => {
    const rect = e.currentTarget.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    dragRef.current = { active: true, lastX: x, lastY: y, startX: x, startY: y };
  };

  const handleCanvasPointerMove = e => {
    if (!dragRef.current.active) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    const dx = x - dragRef.current.lastX;
    const dy = y - dragRef.current.lastY;
    rotRef.current.ry += dx * 0.008;
    rotRef.current.rx = Math.max(-1.25, Math.min(1.25, rotRef.current.rx + dy * 0.008));
    dragRef.current.lastX = x;
    dragRef.current.lastY = y;
  };

  const handleCanvasPointerUp = e => {
    const moved = Math.hypot(
      (e.clientX - e.currentTarget.getBoundingClientRect().left) - (dragRef.current.startX || 0),
      (e.clientY - e.currentTarget.getBoundingClientRect().top) - (dragRef.current.startY || 0)
    );
    dragRef.current.active = false;

    if (moved < 8) {
      const rect = e.currentTarget.getBoundingClientRect();
      const px = e.clientX - rect.left;
      const py = e.clientY - rect.top;
      for (const region of hitRegionsRef.current) {
        if (Math.hypot(px - region.x, py - region.y) <= region.r + 14) {
          setSelectedSectorId(region.id);
          return;
        }
      }
    }
  };

  const handleKeyOrbit = e => {
    const step = 0.14;
    if (e.key === 'ArrowLeft') {
      e.preventDefault();
      rotRef.current.ry -= step;
    } else if (e.key === 'ArrowRight') {
      e.preventDefault();
      rotRef.current.ry += step;
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      rotRef.current.rx = Math.max(-1.25, rotRef.current.rx - step);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      rotRef.current.rx = Math.min(1.25, rotRef.current.rx + step);
    }
  };

  const selectedSector = sectors[selectedSectorId] || sectors.nic;
  const selectedVisual = sectorVisualColor(selectedSector.damage);
  const sectorList = Object.values(sectors);
  const totalDamagePct = Math.round(
    sectorList.reduce((acc, s) => acc + s.damage, 0) / Math.max(1, sectorList.length)
  );
  const destroyedCount = sectorList.filter(s => s.damage >= 100).length;

  const statusMetaMap = {
    offline: {
      title: 'SYSTEM TELEMETRY DOWN / OFFLINE',
      subtitle: 'FastAPI sensor uplink or WebSocket telemetry stream is unreachable.',
      image: resolveAssetUri(STATUS_ART.offline),
      accent: '#EF4444',
      text: '#FCA5A5',
      actionLabel: 'Reconnect Uplink',
    },
    maintenance: {
      title: 'SCHEDULED SYSTEM MAINTENANCE',
      subtitle: 'NIDS neural weights and packet ring buffers are undergoing calibration.',
      image: resolveAssetUri(STATUS_ART.maintenance),
      accent: '#F59E0B',
      text: '#FCD34D',
      actionLabel: 'Check Live Health',
    },
    degraded: {
      title: 'SYSTEM DEGRADED / MODEL QUARANTINE',
      subtitle: 'Anomaly shield operating with degraded inference or warm-up synchronization.',
      image: resolveAssetUri(STATUS_ART.degraded),
      accent: '#C084FC',
      text: '#D8B4FE',
      actionLabel: 'Resync Engine',
    },
  };

  const activeAlertVisual = statusMetaMap[effectiveState] || null;
  const hostLabel = systemProfile?.hostname || 'Local Workstation';
  const osLabel = systemProfile?.os_name || clientDevice.browserPlatform;
  const hostIp = systemProfile?.local_ip || '127.0.0.1';
  const ifaceLabel = systemProfile?.capture_interface || 'default';

  return (
    <div
      ref={cardRef}
      onPointerMove={handleCardPointerMove}
      onPointerLeave={handleCardPointerLeave}
      style={{
        backgroundColor: 'rgba(6, 10, 18, 0.92)',
        border: '1px solid rgba(34, 211, 238, 0.34)',
        borderTopColor: 'rgba(255, 255, 255, 0.16)',
        borderRadius: 18,
        padding: 16,
        color: '#F8FAFC',
        fontFamily: MONO_FONT,
        backdropFilter: 'blur(16px)',
        WebkitBackdropFilter: 'blur(16px)',
        transformStyle: 'preserve-3d',
        transition: 'transform 220ms cubic-bezier(0.2, 0.8, 0.2, 1), border-color 180ms ease',
        boxShadow:
          '0 26px 65px rgba(0, 0, 0, 0.78), 0 0 42px -12px rgba(6, 182, 212, 0.22), inset 0 1px 0 rgba(255, 255, 255, 0.12)',
      }}
    >
      {/* Top User System Identity + Status State Switcher */}
      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 10,
          paddingBottom: 12,
          borderBottom: '1px solid rgba(148, 163, 184, 0.22)',
        }}
      >
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <span
              style={{
                width: 9,
                height: 9,
                borderRadius: 99,
                backgroundColor:
                  effectiveState === 'live'
                    ? destroyedCount > 0
                      ? '#EF4444'
                      : totalDamagePct > 0
                        ? '#FF3B30'
                        : '#22D3EE'
                    : activeAlertVisual?.accent || '#EF4444',
                boxShadow:
                  effectiveState === 'live'
                    ? '0 0 10px rgba(34, 211, 238, 0.75)'
                    : '0 0 10px rgba(239, 68, 68, 0.75)',
              }}
            />
            <span style={{ fontSize: 13.5, fontWeight: 800, letterSpacing: '0.06em', color: '#F8FAFC' }}>
              3D USER SYSTEM DIGITAL TWIN · {hostLabel.toUpperCase()}
            </span>
          </div>
          <div style={{ fontSize: 11.5, color: '#CBD5E1', marginTop: 4 }}>
            Host: {osLabel} ({systemProfile?.cpu_cores || clientDevice.cores || '?'} cores) · IP: {hostIp} · NIC: {ifaceLabel} · API: {getApiBaseUrl()}
          </div>
        </div>

        {/* Interactive System View Mode (Auto mirrors live backend; Down/Maint/Degraded show unique status artworks) */}
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            gap: 6,
            padding: 4,
            borderRadius: 10,
            backgroundColor: 'rgba(3, 5, 11, 0.92)',
            border: '1px solid rgba(148, 163, 184, 0.26)',
          }}
        >
          {[
            { id: 'auto', label: `Auto (${liveSystemState.toUpperCase()})`, color: '#67E8F9' },
            { id: 'live', label: '3D Core', color: '#6EE7B7' },
            { id: 'offline', label: 'Down State', color: '#FCA5A5' },
            { id: 'maintenance', label: 'Maintenance', color: '#FCD34D' },
            { id: 'degraded', label: 'Degraded', color: '#D8B4FE' },
          ].map(tab => {
            const active = statusOverride === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setStatusOverride(tab.id)}
                style={{
                  border: active ? `1px solid ${tab.color}` : '1px solid transparent',
                  backgroundColor: active ? 'rgba(15, 23, 42, 0.9)' : 'transparent',
                  color: active ? tab.color : '#CBD5E1',
                  fontFamily: MONO_FONT,
                  fontSize: 11,
                  fontWeight: 700,
                  padding: '5px 9px',
                  borderRadius: 7,
                  cursor: 'pointer',
                }}
              >
                {tab.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Conditional State: Unique Artwork Views when Offline / Maintenance / Degraded */}
      {effectiveState !== 'live' && activeAlertVisual ? (
        <div
          style={{
            position: 'relative',
            marginTop: 14,
            minHeight: 330,
            borderRadius: 14,
            overflow: 'hidden',
            border: `1px solid ${activeAlertVisual.accent}`,
            backgroundColor: '#020306',
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'flex-end',
          }}
        >
          {activeAlertVisual.image ? (
            <img
              src={activeAlertVisual.image}
              alt={activeAlertVisual.title}
              style={{
                position: 'absolute',
                inset: 0,
                width: '100%',
                height: '100%',
                objectFit: 'cover',
              }}
            />
          ) : null}
          <div
            style={{
              position: 'relative',
              zIndex: 1,
              padding: 20,
              background:
                'linear-gradient(180deg, rgba(2,3,6,0.12) 0%, rgba(2,3,6,0.68) 45%, rgba(2,3,6,0.96) 100%)',
              display: 'flex',
              flexWrap: 'wrap',
              alignItems: 'flex-end',
              justifyContent: 'space-between',
              gap: 12,
            }}
          >
            <div style={{ maxWidth: 660 }}>
              <div
                style={{
                  display: 'inline-block',
                  padding: '4px 10px',
                  borderRadius: 999,
                  border: `1px solid ${activeAlertVisual.accent}`,
                  backgroundColor: 'rgba(2, 3, 6, 0.85)',
                  color: activeAlertVisual.text,
                  fontSize: 11,
                  fontWeight: 800,
                  letterSpacing: '0.08em',
                  marginBottom: 8,
                }}
              >
                {effectiveState.toUpperCase()} MODE ACTIVE
              </div>
              <div style={{ fontSize: 20, fontWeight: 900, color: '#F8FAFC' }}>
                {activeAlertVisual.title}
              </div>
              <div style={{ fontSize: 13, color: '#E2E8F0', marginTop: 4, lineHeight: 1.5 }}>
                {activeAlertVisual.subtitle}
              </div>
            </div>

            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              {statusOverride !== 'auto' ? (
                <button
                  type="button"
                  onClick={() => setStatusOverride('auto')}
                  style={{
                    padding: '9px 14px',
                    borderRadius: 10,
                    border: '1px solid #334155',
                    backgroundColor: '#0A0F1A',
                    color: '#E2E8F0',
                    fontFamily: MONO_FONT,
                    fontSize: 12,
                    fontWeight: 700,
                    cursor: 'pointer',
                  }}
                >
                  Return to Auto ({liveSystemState.toUpperCase()})
                </button>
              ) : null}
              <button
                type="button"
                onClick={() => {
                  setStatusOverride('auto');
                  onReconnect?.();
                }}
                style={{
                  padding: '9px 16px',
                  borderRadius: 10,
                  border: `1px solid ${activeAlertVisual.accent}`,
                  backgroundColor: 'rgba(6, 10, 19, 0.92)',
                  color: activeAlertVisual.text,
                  fontFamily: MONO_FONT,
                  fontSize: 12,
                  fontWeight: 800,
                  cursor: 'pointer',
                }}
              >
                {activeAlertVisual.actionLabel}
              </button>
            </div>
          </div>
        </div>
      ) : (
        /* Live 3D User System Sphere + Sector Damage Inspector */
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            gap: 14,
            marginTop: 14,
          }}
        >
          {/* Left: Interactive 3D Canvas Sphere */}
          <div
            className="canvas-3d-wrapper"
            tabIndex={0}
            onKeyDown={handleKeyOrbit}
            aria-label={`Interactive 3D hologram for user workstation ${hostLabel}. Use arrow keys to rotate 3D core or click sectors below.`}
            style={{
              position: 'relative',
              flex: '1.45 1 420px',
              minWidth: 280,
              height: 360,
              borderRadius: 14,
              border: '1px solid rgba(34, 211, 238, 0.25)',
              backgroundColor: '#020306',
              overflow: 'hidden',
            }}
          >
            <canvas
              ref={canvasRef}
              onPointerDown={handleCanvasPointerDown}
              onPointerMove={handleCanvasPointerMove}
              onPointerUp={handleCanvasPointerUp}
              onPointerCancel={() => {
                dragRef.current.active = false;
              }}
              style={{
                display: 'block',
                width: '100%',
                height: '100%',
                cursor: 'grab',
                touchAction: 'none',
              }}
            />

            {/* Top-left overlay HUD legend */}
            <div
              style={{
                position: 'absolute',
                top: 10,
                left: 10,
                pointerEvents: 'none',
                display: 'flex',
                flexWrap: 'wrap',
                gap: 6,
              }}
            >
              <span
                style={{
                  fontSize: 10.5,
                  fontWeight: 700,
                  padding: '3px 8px',
                  borderRadius: 999,
                  backgroundColor: 'rgba(2, 3, 6, 0.85)',
                  border: '1px solid rgba(34, 211, 238, 0.45)',
                  color: '#67E8F9',
                }}
              >
                CYAN: Healthy
              </span>
              <span
                style={{
                  fontSize: 10.5,
                  fontWeight: 700,
                  padding: '3px 8px',
                  borderRadius: 999,
                  backgroundColor: 'rgba(2, 3, 6, 0.85)',
                  border: '1px solid rgba(255, 59, 48, 0.65)',
                  color: '#FCA5A5',
                }}
              >
                RED → DARK RED: Attack Damage
              </span>
              <span
                style={{
                  fontSize: 10.5,
                  fontWeight: 700,
                  padding: '3px 8px',
                  borderRadius: 999,
                  backgroundColor: 'rgba(2, 3, 6, 0.92)',
                  border: '1px solid rgba(82, 82, 91, 0.7)',
                  color: '#D4D4D8',
                }}
              >
                BLACK: Area Destroyed
              </span>
            </div>

            {/* Bottom-left drag/zoom helper */}
            <div
              style={{
                position: 'absolute',
                bottom: 10,
                left: 12,
                right: 12,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                pointerEvents: 'none',
                fontSize: 11,
                color: '#CBD5E1',
              }}
            >
              <span>Drag to orbit 3D core · Arrow keys supported</span>
              <span style={{ color: totalDamagePct > 0 ? '#FCA5A5' : '#6EE7B7', fontWeight: 700 }}>
                Core Damage: {totalDamagePct}% · Destroyed: {destroyedCount}/5
              </span>
            </div>
          </div>

          {/* Right: Live Host Telemetry & 5-Zone Health Controller */}
          <div
            style={{
              flex: '1 1 320px',
              minWidth: 270,
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'space-between',
              gap: 10,
              backgroundColor: 'rgba(5, 8, 15, 0.90)',
              border: '1px solid rgba(148, 163, 184, 0.25)',
              borderRadius: 14,
              padding: 14,
            }}
          >
            <div>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: 8,
                }}
              >
                <span style={{ fontSize: 12, fontWeight: 800, color: '#67E8F9' }}>
                  USER SYSTEM SECTORS (TAP ZONE)
                </span>
                {totalDamagePct > 0 ? (
                  <button
                    type="button"
                    onClick={restoreAllSectors}
                    style={{
                      border: '1px solid rgba(16, 185, 129, 0.6)',
                      backgroundColor: 'rgba(16, 185, 129, 0.16)',
                      color: '#6EE7B7',
                      fontFamily: MONO_FONT,
                      fontSize: 11,
                      fontWeight: 700,
                      padding: '4px 9px',
                      borderRadius: 7,
                      cursor: 'pointer',
                    }}
                  >
                    Restore All
                  </button>
                ) : null}
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                {sectorList.map(sec => {
                  const vis = sectorVisualColor(sec.damage);
                  const isSel = sec.id === selectedSector.id;
                  const isDestroyed = sec.damage >= 100;
                  return (
                    <button
                      key={sec.id}
                      type="button"
                      onClick={() => setSelectedSectorId(sec.id)}
                      style={{
                        textAlign: 'left',
                        cursor: 'pointer',
                        padding: '8px 10px',
                        borderRadius: 9,
                        fontFamily: MONO_FONT,
                        backgroundColor: isDestroyed
                          ? '#030304'
                          : isSel
                            ? 'rgba(15, 23, 42, 0.95)'
                            : 'rgba(9, 13, 22, 0.85)',
                        border: `1px solid ${isSel ? '#F8FAFC' : vis.badgeBorder}`,
                      }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 8,
                        }}
                      >
                        <span
                          style={{
                            fontSize: 12,
                            fontWeight: 700,
                            color: isDestroyed ? '#A1A1AA' : '#F8FAFC',
                          }}
                        >
                          {sec.label}
                        </span>
                        <span
                          style={{
                            fontSize: 10.5,
                            fontWeight: 800,
                            color: vis.badgeText,
                          }}
                        >
                          {vis.stateLabel} · {sec.damage}%
                        </span>
                      </div>
                      <div
                        style={{
                          marginTop: 5,
                          height: 4,
                          borderRadius: 99,
                          backgroundColor: '#1E293B',
                          overflow: 'hidden',
                        }}
                      >
                        <div
                          style={{
                            width: `${sec.damage === 0 ? 100 : sec.damage}%`,
                            height: '100%',
                            backgroundColor: isDestroyed
                              ? '#18181B'
                              : sec.damage === 0
                                ? '#22D3EE'
                                : vis.stroke,
                          }}
                        />
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Selected Sector Telemetry + Stress/Restore Controls */}
            <div
              style={{
                borderRadius: 10,
                padding: 10,
                backgroundColor: '#020306',
                border: `1px solid ${selectedVisual.badgeBorder}`,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ fontSize: 12, fontWeight: 800, color: selectedVisual.badgeText }}>
                  {selectedSector.label}
                </span>
                <span style={{ fontSize: 11, color: '#CBD5E1' }}>
                  {selectedSector.hits} hits
                </span>
              </div>
              <div style={{ fontSize: 11, color: '#CBD5E1', marginTop: 4 }}>
                Threat Vector: {selectedSector.attackHint}
              </div>
              {selectedSector.lastAttacker ? (
                <div style={{ fontSize: 11, color: '#FCA5A5', marginTop: 3 }}>
                  Last Strike: {selectedSector.lastAttacker} [{selectedSector.lastRule}]
                </div>
              ) : null}

              <div style={{ display: 'flex', gap: 6, marginTop: 8, flexWrap: 'wrap' }}>
                <button
                  type="button"
                  onClick={() => applyTestHit(selectedSector.id)}
                  style={{
                    flex: 1,
                    padding: '6px 8px',
                    borderRadius: 7,
                    border: '1px solid rgba(239, 68, 68, 0.65)',
                    backgroundColor: 'rgba(239, 68, 68, 0.16)',
                    color: '#FCA5A5',
                    fontFamily: MONO_FONT,
                    fontSize: 11,
                    fontWeight: 700,
                    cursor: 'pointer',
                  }}
                >
                  Visual Impact (+25%)
                </button>
                <button
                  type="button"
                  onClick={() => restoreSector(selectedSector.id)}
                  style={{
                    padding: '6px 10px',
                    borderRadius: 7,
                    border: '1px solid rgba(16, 185, 129, 0.55)',
                    backgroundColor: 'rgba(16, 185, 129, 0.14)',
                    color: '#6EE7B7',
                    fontFamily: MONO_FONT,
                    fontSize: 11,
                    fontWeight: 700,
                    cursor: 'pointer',
                  }}
                >
                  Restore
                </button>
                {selectedSector.latestAlert && onSelectAlert ? (
                  <button
                    type="button"
                    onClick={() => onSelectAlert(selectedSector.latestAlert)}
                    style={{
                      padding: '6px 10px',
                      borderRadius: 7,
                      border: '1px solid rgba(34, 211, 238, 0.55)',
                      backgroundColor: 'rgba(6, 182, 212, 0.16)',
                      color: '#67E8F9',
                      fontFamily: MONO_FONT,
                      fontSize: 11,
                      fontWeight: 700,
                      cursor: 'pointer',
                    }}
                  >
                    Inspect Alert
                  </button>
                ) : null}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default UserSystem3DCore;
