import React, { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import type { DashboardSummary } from '../types/api';

type TopologyIP = DashboardSummary['top_ips'][number];

interface Props {
  ips: TopologyIP[];
  liveRunning: boolean;
  totalPackets: number;
  totalAlerts: number;
}

interface HoveredNode {
  ip: TopologyIP;
  x: number;
  y: number;
}

function colorForIp(ip: TopologyIP): number {
  if (ip.tag === 'allowlist') return 0x34d399; // emerald
  if (ip.risk_score >= 70 || ip.tag === 'watchlist') return 0xf43f5e; // rose
  if (ip.risk_score >= 40) return 0xfbbf24; // amber
  return 0x22d3ee; // cyan
}

export const NetworkTopology3D: React.FC<Props> = ({ ips, liveRunning, totalPackets, totalAlerts }) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const [hovered, setHovered] = useState<HoveredNode | null>(null);
  const [webglError, setWebglError] = useState<string | null>(null);

  // Store latest dynamic props in refs so we can read inside animation loop
  const liveRef = useRef(liveRunning);
  liveRef.current = liveRunning;

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'high-performance' });
    } catch {
      setWebglError('WebGL unavailable in this browser environment.');
      return;
    }

    const width = container.clientWidth || 640;
    const height = container.clientHeight || 300;
    renderer.setSize(width, height);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setClearColor(0x000000, 0);
    container.innerHTML = '';
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(44, width / height, 0.1, 100);
    camera.position.set(0, 3.8, 9.6);
    camera.lookAt(0, 0, 0);

    // Subtle ambient + directional cyber lighting
    scene.add(new THREE.AmbientLight(0x94a3b8, 0.9));
    const keyLight = new THREE.PointLight(0x22d3ee, 2.8, 30);
    keyLight.position.set(5, 6, 6);
    scene.add(keyLight);
    const rimLight = new THREE.PointLight(0x818cf8, 2.0, 30);
    rimLight.position.set(-6, 3, -5);
    scene.add(rimLight);

    const worldGroup = new THREE.Group();
    scene.add(worldGroup);

    // Subtle cyber grid plane
    const grid = new THREE.GridHelper(18, 24, 0x1e3a5f, 0x0f1f38);
    grid.position.y = -1.65;
    (grid.material as THREE.Material).opacity = 0.35;
    (grid.material as THREE.Material).transparent = true;
    worldGroup.add(grid);

    // Ambient particle field
    const starCount = 260;
    const starPositions = new Float32Array(starCount * 3);
    for (let i = 0; i < starCount; i++) {
      starPositions[i * 3] = (Math.random() - 0.5) * 26;
      starPositions[i * 3 + 1] = (Math.random() - 0.2) * 12;
      starPositions[i * 3 + 2] = (Math.random() - 0.5) * 22;
    }
    const starGeo = new THREE.BufferGeometry();
    starGeo.setAttribute('position', new THREE.BufferAttribute(starPositions, 3));
    const starMat = new THREE.PointsMaterial({ color: 0x38bdf8, size: 0.055, transparent: true, opacity: 0.45 });
    const stars = new THREE.Points(starGeo, starMat);
    scene.add(stars);

    // Central NetSentinel Sensor Core
    const coreGeo = new THREE.IcosahedronGeometry(0.72, 1);
    const coreMat = new THREE.MeshStandardMaterial({
      color: 0x0891b2,
      emissive: 0x06b6d4,
      emissiveIntensity: 0.65,
      metalness: 0.3,
      roughness: 0.25,
      wireframe: true,
    });
    const coreMesh = new THREE.Mesh(coreGeo, coreMat);
    worldGroup.add(coreMesh);

    const innerGeo = new THREE.SphereGeometry(0.38, 24, 24);
    const innerMat = new THREE.MeshBasicMaterial({
      color: liveRunning ? 0x34d399 : 0x22d3ee,
      transparent: true,
      opacity: 0.85,
    });
    const innerCore = new THREE.Mesh(innerGeo, innerMat);
    worldGroup.add(innerCore);

    // Orbit radar rings
    const ring1 = new THREE.Mesh(
      new THREE.TorusGeometry(1.35, 0.014, 12, 80),
      new THREE.MeshBasicMaterial({ color: liveRunning ? 0x34d399 : 0x22d3ee, transparent: true, opacity: 0.45 })
    );
    ring1.rotation.x = Math.PI / 2;
    worldGroup.add(ring1);

    const ring2 = new THREE.Mesh(
      new THREE.TorusGeometry(3.5, 0.008, 8, 96),
      new THREE.MeshBasicMaterial({ color: 0x334155, transparent: true, opacity: 0.45 })
    );
    ring2.rotation.x = Math.PI / 2;
    ring2.position.y = -0.35;
    worldGroup.add(ring2);

    // Plot real endpoint nodes from backend top_ips
    const nodeMeshes: THREE.Mesh[] = [];
    const pulses: Array<{ curve: THREE.QuadraticBezierCurve3; mesh: THREE.Mesh; speed: number; t: number }> = [];
    const maxNodes = Math.min(ips.length, 10);
    const maxPkts = Math.max(...ips.slice(0, maxNodes).map((x) => x.total_packets), 1);

    ips.slice(0, maxNodes).forEach((ip, idx) => {
      const angle = (idx / Math.max(maxNodes, 1)) * Math.PI * 2 + 0.4;
      const radius = 3.25 + (idx % 2) * 0.7;
      const yPos = ((idx % 3) - 1) * 0.55;
      const targetPos = new THREE.Vector3(Math.cos(angle) * radius, yPos, Math.sin(angle) * radius);

      const hexColor = colorForIp(ip);
      const scale = 0.2 + (ip.total_packets / maxPkts) * 0.22;
      const nodeGeo = new THREE.SphereGeometry(scale, 20, 20);
      const nodeMat = new THREE.MeshStandardMaterial({
        color: hexColor,
        emissive: hexColor,
        emissiveIntensity: ip.risk_score >= 40 ? 0.85 : 0.45,
        roughness: 0.3,
        metalness: 0.2,
      });
      const mesh = new THREE.Mesh(nodeGeo, nodeMat);
      mesh.position.copy(targetPos);
      mesh.userData = { ip };
      worldGroup.add(mesh);
      nodeMeshes.push(mesh);

      // Halo ring for high-risk nodes
      if (ip.risk_score >= 40 || ip.tag === 'watchlist') {
        const halo = new THREE.Mesh(
          new THREE.RingGeometry(scale * 1.4, scale * 1.72, 32),
          new THREE.MeshBasicMaterial({ color: hexColor, side: THREE.DoubleSide, transparent: true, opacity: 0.55 })
        );
        halo.position.copy(targetPos);
        halo.rotation.x = Math.PI / 2;
        worldGroup.add(halo);
      }

      // Curved arc connecting node to core
      const mid = targetPos.clone().multiplyScalar(0.5);
      mid.y += 1.05 + (idx % 2) * 0.45;
      const curve = new THREE.QuadraticBezierCurve3(new THREE.Vector3(0, 0, 0), mid, targetPos);
      const arcPts = curve.getPoints(32);
      const arcGeo = new THREE.BufferGeometry().setFromPoints(arcPts);
      const arcMat = new THREE.LineBasicMaterial({ color: hexColor, transparent: true, opacity: 0.38 });
      worldGroup.add(new THREE.Line(arcGeo, arcMat));

      // Animated traveling packet pulse
      const pulseMesh = new THREE.Mesh(
        new THREE.SphereGeometry(0.065, 10, 10),
        new THREE.MeshBasicMaterial({ color: hexColor })
      );
      worldGroup.add(pulseMesh);
      pulses.push({
        curve,
        mesh: pulseMesh,
        speed: 0.22 + (ip.risk_score / 100) * 0.42 + (liveRunning ? 0.16 : 0),
        t: Math.random(),
      });
    });

    // Interactive orbit & hover raycasting
    let dragging = false;
    let lastX = 0;
    let rotY = 0;
    let targetRotX = 0;
    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2(-10, -10);

    const onPointerDown = (e: PointerEvent) => {
      dragging = true;
      lastX = e.clientX;
    };
    const onPointerUp = () => {
      dragging = false;
    };
    const onPointerMove = (e: PointerEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;

      if (dragging) {
        rotY += (e.clientX - lastX) * 0.008;
        lastX = e.clientX;
      }

      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(nodeMeshes, false);
      if (hits.length > 0) {
        const hitIp = hits[0].object.userData.ip as TopologyIP;
        setHovered({ ip: hitIp, x: e.clientX - rect.left, y: e.clientY - rect.top });
        renderer.domElement.style.cursor = 'pointer';
      } else {
        setHovered(null);
        renderer.domElement.style.cursor = dragging ? 'grabbing' : 'grab';
      }
      targetRotX = pointer.y * 0.14;
    };
    const onPointerLeave = () => {
      dragging = false;
      setHovered(null);
    };

    renderer.domElement.addEventListener('pointerdown', onPointerDown);
    window.addEventListener('pointerup', onPointerUp);
    renderer.domElement.addEventListener('pointermove', onPointerMove);
    renderer.domElement.addEventListener('pointerleave', onPointerLeave);

    const resizeObs = new ResizeObserver(() => {
      if (!container) return;
      const w = container.clientWidth || 640;
      const h = container.clientHeight || 300;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    });
    resizeObs.observe(container);

    let rafId = 0;
    let prevTime = performance.now();
    const animate = (now: number) => {
      rafId = requestAnimationFrame(animate);
      const dt = Math.min((now - prevTime) / 1000, 0.05);
      prevTime = now;

      if (!dragging) {
        rotY += dt * (liveRef.current ? 0.22 : 0.09);
      }
      worldGroup.rotation.y = rotY;
      worldGroup.rotation.x += (targetRotX - worldGroup.rotation.x) * 0.06;

      coreMesh.rotation.y -= dt * 0.45;
      coreMesh.rotation.x += dt * 0.2;
      const pulseScale = 1 + Math.sin(now * 0.004) * (liveRef.current ? 0.12 : 0.05);
      innerCore.scale.setScalar(pulseScale);
      ring1.rotation.z += dt * (liveRef.current ? 0.9 : 0.35);
      stars.rotation.y += dt * 0.015;

      for (const p of pulses) {
        p.t = (p.t + dt * p.speed) % 1;
        p.mesh.position.copy(p.curve.getPointAt(p.t));
      }

      renderer.render(scene, camera);
    };
    rafId = requestAnimationFrame(animate);

    return () => {
      cancelAnimationFrame(rafId);
      resizeObs.disconnect();
      renderer.domElement.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('pointerup', onPointerUp);
      renderer.domElement.removeEventListener('pointermove', onPointerMove);
      renderer.domElement.removeEventListener('pointerleave', onPointerLeave);
      scene.traverse((obj) => {
        if (obj instanceof THREE.Mesh || obj instanceof THREE.Line || obj instanceof THREE.Points) {
          obj.geometry?.dispose();
          const mat = obj.material;
          if (Array.isArray(mat)) mat.forEach((m) => m.dispose());
          else mat?.dispose();
        }
      });
      renderer.dispose();
    };
  }, [ips, liveRunning]);

  if (webglError) {
    return (
      <div className="flex h-72 items-center justify-center rounded-xl border border-slate-800 bg-slate-950/60 text-xs text-slate-400">
        {webglError}
      </div>
    );
  }

  return (
    <div className="relative h-72 w-full overflow-hidden rounded-xl border border-slate-800/90 bg-[radial-gradient(ellipse_at_center,rgba(8,145,178,0.14),rgba(9,13,22,0.92)_70%)]">
      <div ref={containerRef} className="h-full w-full" />

      {/* Top HUD Overlay */}
      <div className="pointer-events-none absolute left-3.5 top-3 flex items-center gap-2 text-[11px]">
        <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/30 bg-slate-950/80 px-2.5 py-1 font-mono text-cyan-200 backdrop-blur">
          <span className={`h-1.5 w-1.5 rounded-full ${liveRunning ? 'animate-pulse bg-emerald-400' : 'bg-cyan-400'}`} />
          3D Threat Topology · {liveRunning ? 'LIVE STREAM' : 'STANDBY'}
        </span>
        <span className="hidden rounded-full border border-slate-700/80 bg-slate-950/75 px-2.5 py-1 font-mono text-slate-300 sm:inline">
          {ips.length} endpoints · {totalPackets.toLocaleString()} pkts · {totalAlerts} alerts
        </span>
      </div>

      {/* Legend */}
      <div className="pointer-events-none absolute bottom-2.5 left-3.5 flex flex-wrap gap-3 rounded-lg border border-slate-800/80 bg-slate-950/75 px-2.5 py-1 font-mono text-[10px] text-slate-300 backdrop-blur">
        <span className="flex items-center gap-1"><i className="h-2 w-2 rounded-full bg-rose-500" /> Critical ≥70</span>
        <span className="flex items-center gap-1"><i className="h-2 w-2 rounded-full bg-amber-400" /> Elevated ≥40</span>
        <span className="flex items-center gap-1"><i className="h-2 w-2 rounded-full bg-cyan-400" /> Normal</span>
        <span className="flex items-center gap-1"><i className="h-2 w-2 rounded-full bg-emerald-400" /> Allowlist</span>
      </div>

      {ips.length === 0 && (
        <div className="pointer-events-none absolute inset-x-0 bottom-12 text-center text-xs text-slate-400">
          Sensor core active — start live capture to plot real network endpoints in 3D
        </div>
      )}

      {/* Drag Hint */}
      <div className="pointer-events-none absolute bottom-2.5 right-3.5 font-mono text-[10px] text-slate-500">
        Drag to orbit · Hover node
      </div>

      {/* Node Tooltip */}
      {hovered && (
        <div
          className="pointer-events-none absolute z-10 rounded-lg border border-cyan-500/40 bg-slate-950/95 px-3 py-2 font-mono text-[11px] shadow-xl backdrop-blur"
          style={{ left: Math.min(hovered.x + 12, 460), top: Math.max(hovered.y - 16, 12) }}
        >
          <div className="font-semibold text-slate-100">{hovered.ip.ip}</div>
          <div className="mt-0.5 text-slate-400">
            Risk: <span className={hovered.ip.risk_score >= 70 ? 'text-rose-400' : hovered.ip.risk_score >= 40 ? 'text-amber-300' : 'text-cyan-300'}>{hovered.ip.risk_score.toFixed(1)}</span>
            {' · '}Alerts: {hovered.ip.alert_count}
          </div>
          <div className="text-slate-500">
            Scope: {hovered.ip.ip_scope} · Pkts: {hovered.ip.total_packets}
          </div>
        </div>
      )}
    </div>
  );
};
