/* ═══════════════════════════════════════════════════════════════
   YA//OS 3.0 — Spatial 3D Core-X1 Hardware & Cyber Defense Shield
   Three.js r186 · RoomEnvironment IBL · Custom GLSL Fresnel Shield
   ═══════════════════════════════════════════════════════════════ */

import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import { TOPOLOGY_NODES, TOPOLOGY_LINKS } from './data.js';

const CAMERA_PRESETS = {
  overview: { pos: new THREE.Vector3(0, 0.55, 8.2), target: new THREE.Vector3(0, 0, 0) },
  chassis: { pos: new THREE.Vector3(4.1, 2.3, 4.4), target: new THREE.Vector3(0, 0, 0) },
  shield: { pos: new THREE.Vector3(-4.8, 1.8, 5.6), target: new THREE.Vector3(0, 0, 0) },
  matrix: { pos: new THREE.Vector3(0.4, 5.2, 4.6), target: new THREE.Vector3(0, 0, 0) },
  topology: { pos: new THREE.Vector3(0, 0.5, 9.0), target: new THREE.Vector3(0, -0.05, 0) },
};

const SHIELD_VERT = /* glsl */ `
  varying vec3 vWorldNormal;
  varying vec3 vWorldPosition;
  varying vec3 vLocalPos;

  void main() {
    vLocalPos = normalize(position);
    vWorldNormal = normalize(mat3(modelMatrix) * normal);
    vec4 wp = modelMatrix * vec4(position, 1.0);
    vWorldPosition = wp.xyz;
    gl_Position = projectionMatrix * viewMatrix * wp;
  }
`;

const SHIELD_FRAG = /* glsl */ `
  uniform float uTime;
  uniform vec3 uColor;
  uniform vec3 uImpactPoint;
  uniform float uImpactStrength;
  uniform float uBaseOpacity;
  uniform float uSurge;

  varying vec3 vWorldNormal;
  varying vec3 vWorldPosition;
  varying vec3 vLocalPos;

  // Crisp procedural hex-lattice edge distance
  float hexDist(vec2 p) {
    p = abs(p);
    float c = dot(p, normalize(vec2(1.0, 1.7320508)));
    return max(c, p.x);
  }

  float hexGrid(vec2 uv) {
    vec2 r = vec2(1.0, 1.7320508);
    vec2 h = r * 0.5;
    vec2 a = mod(uv, r) - h;
    vec2 b = mod(uv - h, r) - h;
    vec2 gv = dot(a, a) < dot(b, b) ? a : b;
    float d = 0.5 - hexDist(gv);
    return smoothstep(0.065, 0.015, d);
  }

  void main() {
    vec3 viewDir = normalize(cameraPosition - vWorldPosition);
    float ndv = max(dot(viewDir, normalize(vWorldNormal)), 0.0);
    float fresnel = pow(1.0 - ndv, 2.4);

    // Spherical UV projection for hex lattice
    float lon = atan(vLocalPos.z, vLocalPos.x);
    float lat = asin(clamp(vLocalPos.y, -1.0, 1.0));
    vec2 gridUv = vec2(lon * 3.82, lat * 6.4);
    float hex = hexGrid(gridUv);

    // Sweeping vertical telemetry scanline
    float scan = smoothstep(0.92, 1.0, sin(vLocalPos.y * 5.2 - uTime * (1.8 + uSurge * 2.5)));

    // Reactive impact ripple on attack contact (uImpactPoint pre-normalized on CPU)
    float distToImpact = distance(normalize(vLocalPos), uImpactPoint);
    float rippleWave = sin(distToImpact * 18.0 - (1.0 - uImpactStrength) * 14.0);
    float impactRing = smoothstep(0.2, 1.0, rippleWave) * exp(-distToImpact * 3.1) * uImpactStrength;
    float impactCore = exp(-distToImpact * 6.5) * uImpactStrength;

    float pattern = fresnel * (0.68 + hex * 0.55) + hex * 0.14 + scan * 0.24 * (0.4 + fresnel);
    vec3 impactCol = mix(uColor, vec3(1.0, 0.34, 0.45), 0.72);
    vec3 col = uColor * (pattern * 1.15) + impactCol * (impactRing * 1.35 + impactCore * 1.8);

    float alpha = clamp((fresnel * 0.52 + hex * 0.12 + scan * 0.14 + impactRing * 0.65 + impactCore * 0.85) * uBaseOpacity, 0.0, 0.92);

    gl_FragColor = vec4(col, alpha);
    #include <tonemapping_fragment>
    #include <colorspace_fragment>
  }
`;

function latLonToVec3(lat, lon, radius) {
  const phi = THREE.MathUtils.degToRad(90 - lat);
  const theta = THREE.MathUtils.degToRad(lon + 180);
  return new THREE.Vector3(
    -radius * Math.sin(phi) * Math.cos(theta),
    radius * Math.cos(phi),
    radius * Math.sin(phi) * Math.sin(theta)
  );
}

export class SpatialScene {
  constructor(canvas) {
    this.canvas = canvas;
    this.available = false;
    this.theme = 'obsidian';
    this.defenseMode = 'ips';
    this.showcaseMode = false;
    this.stageView = 'core'; // 'core' | 'topology'
    this.failoverActive = false;
    this.selectedTopoId = 'core-a';
    this.onTopologyNodeSelect = null;
    this.topoPickables = [];
    this.topoNodeMap = new Map();
    this.topoLinks = [];
    this._pointerDownPos = null;
    this.surgeLevel = 0;
    this.targetSurge = 0;
    this.pointer = { x: 0, y: 0, tx: 0, ty: 0 };
    this.cameraLerp = null;
    this.impactStrength = 0;
    this.impactPoint = new THREE.Vector3(0.5, 0.5, 0.7).normalize();
    this.recoilOffset = new THREE.Vector3();
    this.recoilVel = new THREE.Vector3();
    this.impactSpinBoost = 0;
    this.stageMorph = 1;
    this.sparksActive = 0;
    this.activeArcs = [];
    this.arcPool = [];
    this.interacting = false;
    this._frameIdx = 0;
    this._mobileDirtyFrames = 3;
    // Reusable scratch objects (zero per-frame GC allocations)
    this._tmpCol = new THREE.Color();
    this._tmpCyan = new THREE.Color(0x38e8ff);
    this._tmpCrimson = new THREE.Color(0xff4d6d);
    this._tmpEmerald = new THREE.Color(0x2ee59d);
    this._tmpAmber = new THREE.Color(0xffb454);
    this._tmpVec = new THREE.Vector3();
    this._tmpVecB = new THREE.Vector3();
    this._tmpDummy = new THREE.Object3D();
    this._raycaster = new THREE.Raycaster();
    this._ndc = new THREE.Vector2();
    this.disposed = false;

    try {
      this._init();
      this.available = true;
    } catch (err) {
      console.warn('YA//OS WebGL backdrop unavailable; using CSS fallback.', err);
    }
  }

  _init() {
    this.renderer = new THREE.WebGLRenderer({
      canvas: this.canvas,
      antialias: true,
      alpha: true,
      powerPreference: 'high-performance',
    });
    this.renderer.setPixelRatio(window.innerWidth <= 900 ? 1 : Math.min(window.devicePixelRatio || 1, 1.5));
    this.renderer.setSize(window.innerWidth, window.innerHeight);
    this.renderer.toneMapping = THREE.ACESFilmicToneMapping;
    this.renderer.toneMappingExposure = 1.15;
    this.renderer.setClearColor(0x000000, 0);

    this.scene = new THREE.Scene();
    this.scene.fog = new THREE.FogExp2(0x04070e, 0.042);

    this.camera = new THREE.PerspectiveCamera(42, window.innerWidth / window.innerHeight, 0.1, 100);
    this.camera.position.copy(this._scaledPresetPos(CAMERA_PRESETS.overview.pos));

    // Neutral studio IBL reflections
    const pmrem = new THREE.PMREMGenerator(this.renderer);
    const room = new RoomEnvironment();
    this.envTex = pmrem.fromScene(room, 0.04).texture;
    this.scene.environment = this.envTex;
    this.scene.environmentIntensity = 0.75;
    room.dispose();
    pmrem.dispose();

    // Controls (enabled only in 3D Inspect mode)
    this.controls = new OrbitControls(this.camera, this.canvas);
    this.controls.enabled = false;
    this.controls.enableDamping = true;
    this.controls.dampingFactor = 0.06;
    this.controls.minDistance = 4.2;
    this.controls.maxDistance = 20;
    this.controls.enablePan = false;
    this.controls.addEventListener('start', () => {
      this.cameraLerp = null;
    });

    this._buildLights();
    this._buildCore();
    this._buildShield();
    this._buildTopology();
    this._buildParticles();
    this._buildSparks();
    this._buildArcPool();

    this.timer = new THREE.Timer();
    this.timer.connect(document);

    this._onResize = this._handleResize.bind(this);
    this._onPointerMove = this._handlePointerMove.bind(this);
    this._onCanvasPointerDown = this._handleCanvasPointerDown.bind(this);
    this._onCanvasPointerUp = this._handleCanvasPointerUp.bind(this);
    window.addEventListener('resize', this._onResize);
    window.addEventListener('pointermove', this._onPointerMove, { passive: true });
    this.canvas.addEventListener('pointerdown', this._onCanvasPointerDown);
    this.canvas.addEventListener('pointerup', this._onCanvasPointerUp);

    this.renderer.setAnimationLoop(() => this._tick());
  }

  _buildLights() {
    this.hemiLight = new THREE.HemisphereLight(0xa5d8ff, 0x0b1220, 0.55);
    this.scene.add(this.hemiLight);

    this.keyLight = new THREE.DirectionalLight(0xe6f4ff, 2.6);
    this.keyLight.position.set(5, 6.5, 6);
    this.scene.add(this.keyLight);

    this.cyanRim = new THREE.PointLight(0x38e8ff, 78, 18, 2);
    this.cyanRim.position.set(-4.6, 2.2, 4.2);
    this.scene.add(this.cyanRim);

    this.amberAccent = new THREE.PointLight(0xffb454, 52, 16, 2);
    this.amberAccent.position.set(4.5, -2.5, 3.2);
    this.scene.add(this.amberAccent);
  }

  _buildCore() {
    this.coreGroup = new THREE.Group();
    this.scene.add(this.coreGroup);

    // Anodized titanium chassis material
    this.chassisMat = new THREE.MeshPhysicalMaterial({
      color: 0x162133,
      metalness: 0.9,
      roughness: 0.22,
      clearcoat: 1.0,
      clearcoatRoughness: 0.12,
    });

    this.chromeMat = new THREE.MeshStandardMaterial({
      color: 0x9ab3cc,
      metalness: 0.95,
      roughness: 0.16,
    });

    // Upper & lower precision hexagonal chassis plates
    const plateGeo = new THREE.CylinderGeometry(1.52, 1.66, 0.2, 6);
    this.topPlate = new THREE.Mesh(plateGeo, this.chassisMat);
    this.topPlate.position.y = 0.78;
    this.coreGroup.add(this.topPlate);

    this.botPlate = new THREE.Mesh(plateGeo, this.chassisMat);
    this.botPlate.position.y = -0.78;
    this.botPlate.rotation.x = Math.PI;
    this.coreGroup.add(this.botPlate);

    // Machined chamfer bezel rings
    const collarGeo = new THREE.TorusGeometry(1.48, 0.04, 16, 6);
    const topCollar = new THREE.Mesh(collarGeo, this.chromeMat);
    topCollar.rotation.x = Math.PI / 2;
    topCollar.rotation.z = Math.PI / 6;
    topCollar.position.y = 0.67;
    this.coreGroup.add(topCollar);

    const botCollar = topCollar.clone();
    botCollar.position.y = -0.67;
    this.coreGroup.add(botCollar);

    // Six vertical structural pillars linking plates
    const pillarGeo = new THREE.CylinderGeometry(0.055, 0.055, 1.48, 12);
    for (let i = 0; i < 6; i++) {
      const a = (i / 6) * Math.PI * 2 + Math.PI / 6;
      const p = new THREE.Mesh(pillarGeo, this.chromeMat);
      p.position.set(Math.cos(a) * 1.32, 0, Math.sin(a) * 1.32);
      this.coreGroup.add(p);
    }

    // Equatorial machined band
    const bandGeo = new THREE.CylinderGeometry(1.76, 1.76, 0.16, 48, 1, true);
    this.bandMat = new THREE.MeshPhysicalMaterial({
      color: 0x0d1524,
      metalness: 0.85,
      roughness: 0.28,
      side: THREE.DoubleSide,
    });
    this.equatorBand = new THREE.Mesh(bandGeo, this.bandMat);
    this.coreGroup.add(this.equatorBand);

    // Central iridescent optical crystal core
    const crystalGeo = new THREE.IcosahedronGeometry(0.92, 1);
    this.crystalMat = new THREE.MeshPhysicalMaterial({
      color: 0x164e63,
      metalness: 0.15,
      roughness: 0.08,
      clearcoat: 1.0,
      iridescence: 0.72,
      iridescenceIOR: 1.35,
      transparent: true,
      opacity: 0.86,
      flatShading: true,
    });
    this.crystalMesh = new THREE.Mesh(crystalGeo, this.crystalMat);
    this.coreGroup.add(this.crystalMesh);

    // Inner glowing energy seed
    const seedGeo = new THREE.OctahedronGeometry(0.42, 0);
    this.seedMat = new THREE.MeshBasicMaterial({ color: 0x38e8ff });
    this.seedMesh = new THREE.Mesh(seedGeo, this.seedMat);
    this.coreGroup.add(this.seedMesh);

    // Delicate inner wireframe cage around crystal
    const cageGeo = new THREE.EdgesGeometry(new THREE.IcosahedronGeometry(1.12, 1));
    this.cageMat = new THREE.LineBasicMaterial({ color: 0x38e8ff, transparent: true, opacity: 0.42 });
    this.cageLines = new THREE.LineSegments(cageGeo, this.cageMat);
    this.coreGroup.add(this.cageLines);

    // 24 equatorial status LEDs via single InstancedMesh
    this.ledCount = 24;
    const ledGeo = new THREE.BoxGeometry(0.11, 0.045, 0.045);
    this.ledMat = new THREE.MeshBasicMaterial({ color: 0xffffff });
    this.leds = new THREE.InstancedMesh(ledGeo, this.ledMat, this.ledCount);
    const dummy = new THREE.Object3D();
    const initColor = new THREE.Color(0x38e8ff);
    for (let i = 0; i < this.ledCount; i++) {
      const a = (i / this.ledCount) * Math.PI * 2;
      dummy.position.set(Math.cos(a) * 1.79, 0, Math.sin(a) * 1.79);
      dummy.rotation.set(0, -a + Math.PI / 2, 0);
      dummy.updateMatrix();
      this.leds.setMatrixAt(i, dummy.matrix);
      this.leds.setColorAt(i, initColor);
    }
    this.leds.instanceMatrix.needsUpdate = true;
    this.leds.instanceColor.needsUpdate = true;
    this.coreGroup.add(this.leds);

    // Counter-rotating gyroscope telemetry rings
    this.gyroOuter = new THREE.Group();
    const ringGeo1 = new THREE.TorusGeometry(2.18, 0.018, 12, 96);
    this.ringMat1 = new THREE.MeshStandardMaterial({
      color: 0x38e8ff,
      metalness: 0.8,
      roughness: 0.25,
      emissive: 0x0ea5e9,
      emissiveIntensity: 0.5,
    });
    const r1 = new THREE.Mesh(ringGeo1, this.ringMat1);
    this.gyroOuter.add(r1);

    // Precision tick marks on outer ring (InstancedMesh)
    const tickCount = 36;
    const tickGeo = new THREE.BoxGeometry(0.016, 0.11, 0.016);
    const tickMat = new THREE.MeshBasicMaterial({ color: 0x7dd3fc, transparent: true, opacity: 0.72 });
    const ticks = new THREE.InstancedMesh(tickGeo, tickMat, tickCount);
    for (let i = 0; i < tickCount; i++) {
      const a = (i / tickCount) * Math.PI * 2;
      dummy.position.set(Math.cos(a) * 2.18, Math.sin(a) * 2.18, 0);
      dummy.rotation.set(0, 0, a + Math.PI / 2);
      dummy.scale.setScalar(i % 3 === 0 ? 1.35 : 0.7);
      dummy.updateMatrix();
      ticks.setMatrixAt(i, dummy.matrix);
    }
    ticks.instanceMatrix.needsUpdate = true;
    this.gyroOuter.add(ticks);
    this.gyroOuter.rotation.x = THREE.MathUtils.degToRad(58);
    this.gyroOuter.rotation.y = THREE.MathUtils.degToRad(18);
    this.coreGroup.add(this.gyroOuter);

    this.gyroInner = new THREE.Group();
    const ringGeo2 = new THREE.TorusGeometry(1.98, 0.012, 10, 84);
    this.ringMat2 = new THREE.MeshStandardMaterial({
      color: 0xffb454,
      metalness: 0.75,
      roughness: 0.25,
      emissive: 0xd97706,
      emissiveIntensity: 0.45,
    });
    const r2 = new THREE.Mesh(ringGeo2, this.ringMat2);
    this.gyroInner.add(r2);
    this.gyroInner.rotation.x = THREE.MathUtils.degToRad(-46);
    this.gyroInner.rotation.z = THREE.MathUtils.degToRad(32);
    this.coreGroup.add(this.gyroInner);
  }

  _buildShield() {
    const isMob = window.innerWidth <= 900;
    const shieldGeo = new THREE.SphereGeometry(2.68, isMob ? 24 : 36, isMob ? 18 : 24);
    this.shieldMat = new THREE.ShaderMaterial({
      uniforms: {
        uTime: { value: 0 },
        uColor: { value: new THREE.Color(0x38e8ff) },
        uImpactPoint: { value: this.impactPoint.clone() },
        uImpactStrength: { value: 0 },
        uBaseOpacity: { value: 0.92 },
        uSurge: { value: 0 },
      },
      vertexShader: SHIELD_VERT,
      fragmentShader: SHIELD_FRAG,
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
      side: THREE.FrontSide,
    });
    this.shieldMesh = new THREE.Mesh(shieldGeo, this.shieldMat);
    this.coreGroup.add(this.shieldMesh);
  }

  _makeNodeLabel(text, subtext) {
    const c = document.createElement('canvas');
    c.width = 320;
    c.height = 84;
    const ctx = c.getContext('2d');
    ctx.fillStyle = 'rgba(6, 12, 24, 0.86)';
    ctx.strokeStyle = 'rgba(56, 232, 255, 0.55)';
    ctx.lineWidth = 3;
    ctx.beginPath();
    ctx.roundRect(6, 6, 308, 72, 16);
    ctx.fill();
    ctx.stroke();

    ctx.fillStyle = '#f0f6fc';
    ctx.font = '700 24px monospace';
    ctx.textAlign = 'center';
    ctx.fillText(text, 160, 38);
    ctx.fillStyle = '#38e8ff';
    ctx.font = '500 15px monospace';
    ctx.fillText(subtext, 160, 62);

    const tex = new THREE.CanvasTexture(c);
    tex.colorSpace = THREE.SRGBColorSpace;
    const mat = new THREE.SpriteMaterial({ map: tex, transparent: true, depthTest: false });
    const sprite = new THREE.Sprite(mat);
    sprite.scale.set(1.65, 0.43, 1);
    return sprite;
  }

  _buildTopology() {
    this.topologyGroup = new THREE.Group();
    this.topologyGroup.visible = false;
    this.scene.add(this.topologyGroup);

    this.topoBodyMat = new THREE.MeshPhysicalMaterial({
      color: 0x16243a,
      metalness: 0.82,
      roughness: 0.24,
      clearcoat: 0.8,
      clearcoatRoughness: 0.16,
    });

    const ringGeo = new THREE.TorusGeometry(0.58, 0.032, 12, 36);
    const selectGeo = new THREE.TorusGeometry(0.74, 0.04, 12, 48);
    this.topoSelectRing = new THREE.Mesh(
      selectGeo,
      new THREE.MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.9 })
    );
    this.topoSelectRing.rotation.x = Math.PI / 2;
    this.topologyGroup.add(this.topoSelectRing);

    TOPOLOGY_NODES.forEach((node) => {
      const group = new THREE.Group();
      group.position.set(node.pos[0], node.pos[1], node.pos[2]);

      let geo;
      if (node.type === 'router') geo = new THREE.CylinderGeometry(0.46, 0.46, 0.34, 24);
      else if (node.type === 'firewall') geo = new THREE.BoxGeometry(0.78, 0.56, 0.42);
      else if (node.type === 'switch') geo = new THREE.BoxGeometry(0.96, 0.28, 0.62);
      else if (node.type === 'vpn') geo = new THREE.OctahedronGeometry(0.42, 0);
      else geo = new THREE.CylinderGeometry(0.4, 0.46, 0.34, 6);

      const mesh = new THREE.Mesh(geo, this.topoBodyMat.clone());
      mesh.userData.topologyNodeId = node.id;
      group.add(mesh);
      this.topoPickables.push(mesh);

      const edgeMat = new THREE.LineBasicMaterial({ color: 0x38e8ff, transparent: true, opacity: 0.72 });
      const edges = new THREE.LineSegments(new THREE.EdgesGeometry(geo), edgeMat);
      group.add(edges);

      const ringMat = new THREE.MeshBasicMaterial({ color: 0x38e8ff, transparent: true, opacity: 0.85 });
      const ring = new THREE.Mesh(ringGeo, ringMat);
      ring.rotation.x = Math.PI / 2;
      ring.position.y = -0.3;
      group.add(ring);

      const sprite = this._makeNodeLabel(node.name, node.ip.split(' ')[0]);
      sprite.position.set(0, 0.64, 0);
      group.add(sprite);

      this.topologyGroup.add(group);
      this.topoNodeMap.set(node.id, { node, group, mesh, edgeMat, ringMat });
    });

    // Fiber links connecting nodes
    const upVec = new THREE.Vector3(0, 1, 0);
    TOPOLOGY_LINKS.forEach((lk) => {
      const a = this.topoNodeMap.get(lk.from)?.node;
      const b = this.topoNodeMap.get(lk.to)?.node;
      if (!a || !b) return;
      const va = new THREE.Vector3(...a.pos);
      const vb = new THREE.Vector3(...b.pos);
      const dir = new THREE.Vector3().subVectors(vb, va);
      const len = dir.length();
      const cylGeo = new THREE.CylinderGeometry(0.028, 0.028, len, 8);
      const mat = new THREE.MeshBasicMaterial({ color: 0x38e8ff, transparent: true, opacity: 0.8 });
      const cyl = new THREE.Mesh(cylGeo, mat);
      cyl.position.copy(va).add(vb).multiplyScalar(0.5);
      cyl.quaternion.setFromUnitVectors(upVec, dir.clone().normalize());
      this.topologyGroup.add(cyl);
      this.topoLinks.push({ ...lk, a: va, b: vb, mat, mesh: cyl });
    });

    // Instanced packet beads traveling along active links (zero per-frame alloc)
    this.topoBeadCount = 24;
    const beadGeo = new THREE.SphereGeometry(0.075, 10, 8);
    this.topoBeadMat = new THREE.MeshBasicMaterial({ color: 0xffffff });
    this.topoBeads = new THREE.InstancedMesh(beadGeo, this.topoBeadMat, this.topoBeadCount);
    this.topoBeads.instanceMatrix.setUsage(THREE.DynamicDrawUsage);
    for (let i = 0; i < this.topoBeadCount; i++) {
      this.topoBeads.setColorAt(i, this._tmpCyan);
    }
    this.topoBeads.instanceColor.needsUpdate = true;
    this.topologyGroup.add(this.topoBeads);

    this.selectTopologyNode(this.selectedTopoId, false);
    this._syncTopologyVisuals();
  }

  _syncTopologyVisuals() {
    if (!this.topologyGroup) return;
    const isLight = this.theme === 'studio';
    const colCyan = isLight ? 0x0284c7 : 0x38e8ff;
    const colEmerald = isLight ? 0x059669 : 0x2ee59d;
    const colAmber = isLight ? 0xd97706 : 0xffb454;
    const colCrimson = isLight ? 0xdc2626 : 0xff4d6d;
    const colMuted = isLight ? 0x64748b : 0x334155;

    this.topoNodeMap.forEach(({ node, mesh, edgeMat, ringMat }) => {
      mesh.material.color.setHex(isLight ? 0xdbe4ef : 0x16243a);
      mesh.material.metalness = isLight ? 0.45 : 0.82;
      mesh.material.roughness = isLight ? 0.34 : 0.24;
      let accent = colCyan;
      if (this.failoverActive) {
        if (node.id === 'core-a') accent = colCrimson;
        else if (node.id === 'core-b' || node.id === 'vpn-tunnel' || node.id === 'branch-vlan') accent = colEmerald;
        else if (node.id === 'asa-fw') accent = colAmber;
      } else if (node.id === 'core-b') {
        accent = colAmber;
      }
      edgeMat.color.setHex(accent);
      ringMat.color.setHex(accent);
    });

    this.topoLinks.forEach((lk) => {
      if (lk.pathGroup === 'always') {
        lk.mat.color.setHex(colCyan);
        lk.mat.opacity = 0.9;
      } else if (lk.pathGroup === 'peer') {
        lk.mat.color.setHex(this.failoverActive ? colCrimson : colAmber);
        lk.mat.opacity = this.failoverActive ? 0.38 : 0.72;
      } else if (lk.pathGroup === 'primary') {
        lk.mat.color.setHex(this.failoverActive ? colCrimson : colCyan);
        lk.mat.opacity = this.failoverActive ? 0.35 : 0.88;
      } else if (lk.pathGroup === 'standby') {
        lk.mat.color.setHex(this.failoverActive ? colEmerald : colMuted);
        lk.mat.opacity = this.failoverActive ? 0.95 : 0.42;
      }
    });
  }

  setStageView(view) {
    this.stageView = view === 'topology' ? 'topology' : 'core';
    if (!this.available) return;
    this._markMobileDirty(3);
    const isTopo = this.stageView === 'topology';
    this.coreGroup.visible = !isTopo;
    this.topologyGroup.visible = isTopo;
    this.stageMorph = 0.9;
    if (isTopo) {
      this._syncTopologyVisuals();
      this.setPreset('topology');
    } else {
      this.setPreset('overview');
    }
  }

  setFailover(active) {
    this.failoverActive = Boolean(active);
    this._syncTopologyVisuals();
    this._markMobileDirty(3);
  }

  selectTopologyNode(id, emit = true) {
    const entry = this.topoNodeMap.get(id);
    if (!entry) return;
    this.selectedTopoId = id;
    this._markMobileDirty(3);
    if (this.topoSelectRing) {
      this.topoSelectRing.position.set(entry.node.pos[0], entry.node.pos[1] - 0.3, entry.node.pos[2]);
    }
    if (emit && this.onTopologyNodeSelect) {
      this.onTopologyNodeSelect(entry.node);
    }
  }

  _handleCanvasPointerDown(e) {
    this._pointerDownPos = { x: e.clientX, y: e.clientY };
  }

  _handleCanvasPointerUp(e) {
    if (!this.available || !this.showcaseMode || this.stageView !== 'topology' || !this._pointerDownPos) return;
    const dist = Math.hypot(e.clientX - this._pointerDownPos.x, e.clientY - this._pointerDownPos.y);
    this._pointerDownPos = null;
    if (dist > 6) return;

    const rect = this.canvas.getBoundingClientRect();
    this._ndc.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
    this._ndc.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
    this._raycaster.setFromCamera(this._ndc, this.camera);
    const hits = this._raycaster.intersectObjects(this.topoPickables, false);
    if (hits.length > 0) {
      const nodeId = hits[0].object.userData.topologyNodeId;
      if (nodeId) this.selectTopologyNode(nodeId, true);
    }
  }

  _buildParticles() {
    const count = window.innerWidth <= 900 ? 90 : 190;
    const positions = new Float32Array(count * 3);
    for (let i = 0; i < count; i++) {
      const r = 3.8 + Math.random() * 8.5;
      const theta = Math.random() * Math.PI * 2;
      const phi = Math.acos(2 * Math.random() - 1);
      positions[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      positions[i * 3 + 1] = r * Math.cos(phi) * 0.72;
      positions[i * 3 + 2] = r * Math.sin(phi) * Math.sin(theta);
    }
    const geo = new THREE.BufferGeometry();
    geo.setAttribute('position', new THREE.BufferAttribute(positions, 3));
    this.particleMat = new THREE.PointsMaterial({
      color: 0x7dd3fc,
      size: 0.055,
      transparent: true,
      opacity: 0.52,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
    });
    this.particles = new THREE.Points(geo, this.particleMat);
    this.scene.add(this.particles);
  }

  _buildSparks() {
    this.sparkCount = 48;
    const pos = new Float32Array(this.sparkCount * 3);
    const col = new Float32Array(this.sparkCount * 3);
    this.sparkVel = new Float32Array(this.sparkCount * 3);
    this.sparkLife = new Float32Array(this.sparkCount);
    this.sparkGeo = new THREE.BufferGeometry();
    this.sparkGeo.setAttribute('position', new THREE.BufferAttribute(pos, 3));
    this.sparkGeo.setAttribute('color', new THREE.BufferAttribute(col, 3));
    this.sparkMat = new THREE.PointsMaterial({
      size: 0.11,
      vertexColors: true,
      transparent: true,
      opacity: 0.95,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
    });
    this.sparkPoints = new THREE.Points(this.sparkGeo, this.sparkMat);
    this.sparkPoints.visible = false;
    this.scene.add(this.sparkPoints);
  }

  _spawnImpactSparks(normalVec, colorObj) {
    if (!this.sparkGeo) return;
    const pos = this.sparkGeo.attributes.position.array;
    const col = this.sparkGeo.attributes.color.array;
    const originX = normalVec.x * 2.68;
    const originY = normalVec.y * 2.68;
    const originZ = normalVec.z * 2.68;
    let spawned = 0;
    for (let i = 0; i < this.sparkCount && spawned < 16; i++) {
      if (this.sparkLife[i] > 0.05) continue;
      const idx = i * 3;
      pos[idx] = originX;
      pos[idx + 1] = originY;
      pos[idx + 2] = originZ;
      const spd = 1.6 + Math.random() * 2.8;
      this.sparkVel[idx] = (normalVec.x + (Math.random() - 0.5) * 1.35) * spd;
      this.sparkVel[idx + 1] = (normalVec.y + (Math.random() - 0.5) * 1.35) * spd;
      this.sparkVel[idx + 2] = (normalVec.z + (Math.random() - 0.5) * 1.35) * spd;
      col[idx] = colorObj.r;
      col[idx + 1] = colorObj.g;
      col[idx + 2] = colorObj.b;
      this.sparkLife[i] = 0.55 + Math.random() * 0.35;
      spawned++;
    }
    this.sparksActive = 1;
    this.sparkPoints.visible = true;
    this.sparkGeo.attributes.position.needsUpdate = true;
    this.sparkGeo.attributes.color.needsUpdate = true;
  }

  _buildArcPool() {
    const segs = 20;
    const poolSize = 18;
    const headGeo = new THREE.SphereGeometry(0.065, 10, 8);
    for (let i = 0; i < poolSize; i++) {
      const lineGeo = new THREE.BufferGeometry();
      const posArr = new Float32Array((segs + 1) * 3);
      lineGeo.setAttribute('position', new THREE.BufferAttribute(posArr, 3));
      const lineMat = new THREE.LineBasicMaterial({
        color: 0xff4d6d,
        transparent: true,
        opacity: 0,
        blending: THREE.AdditiveBlending,
      });
      const line = new THREE.Line(lineGeo, lineMat);
      line.visible = false;
      this.scene.add(line);

      const headMat = new THREE.MeshBasicMaterial({ color: 0xff4d6d, transparent: true, opacity: 0 });
      const head = new THREE.Mesh(headGeo, headMat);
      head.visible = false;
      this.scene.add(head);

      this.arcPool.push({
        busy: false,
        segs,
        line,
        head,
        progress: 0,
        speed: 1,
        curve: null,
        impacted: false,
        endLocal: new THREE.Vector3(),
      });
    }
  }

  triggerAttackArc(severity = 'high', fromLatLon = null) {
    if (!this.available || this.disposed) return;
    const slot = this.arcPool.find((s) => !s.busy);
    if (!slot) return;

    const colorHex = severity === 'critical' ? 0xff4d6d : severity === 'high' ? 0xffb454 : 0x38e8ff;
    slot.line.material.color.setHex(colorHex);
    slot.head.material.color.setHex(colorHex);

    const lat = fromLatLon ? fromLatLon.lat : (Math.random() - 0.5) * 120;
    const lon = fromLatLon ? fromLatLon.lon : (Math.random() - 0.5) * 360;
    const start = latLonToVec3(lat, lon, 7.4 + Math.random() * 1.4);
    const end = start.clone().normalize().multiplyScalar(2.68);

    // Offset control point slightly perpendicular to create an elegant orbital curve
    const mid = start.clone().lerp(end, 0.5);
    const tangent = new THREE.Vector3(-mid.z, mid.y * 0.25 + 1.1, mid.x).normalize();
    mid.addScaledVector(tangent, 1.45 + Math.random() * 0.8);

    slot.curve = new THREE.QuadraticBezierCurve3(start, mid, end);
    slot.progress = 0;
    slot.speed = this.targetSurge > 0.5 ? 1.55 : 0.95;
    slot.impacted = false;
    slot.busy = true;
    slot.endLocal.copy(end).normalize();
    slot.line.visible = true;
    slot.head.visible = true;
    this.activeArcs.push(slot);
    this._markMobileDirty(30);
  }

  _markMobileDirty(frames = 3) {
    this._mobileDirtyFrames = Math.max(this._mobileDirtyFrames, frames);
  }

  _scaledPresetPos(vec) {
    const out = vec.clone();
    const aspect = window.innerWidth / Math.max(1, window.innerHeight);
    if (aspect < 0.78) {
      out.z *= Math.min(1.85, 0.88 / Math.max(0.45, aspect));
    }
    return out;
  }

  setTheme(theme) {
    this.theme = theme;
    if (!this.available) return;
    this._markMobileDirty(3);
    if (theme === 'studio') {
      this.scene.fog.color.setHex(0xe6ecf4);
      this.scene.fog.density = 0.025;
      this.scene.environmentIntensity = 1.05;
      this.chassisMat.color.setHex(0xd4dde8);
      this.chassisMat.roughness = 0.28;
      this.chassisMat.metalness = 0.65;
      this.chromeMat.color.setHex(0x475569);
      this.bandMat.color.setHex(0xc4d0df);
      this.hemiLight.intensity = 1.1;
      this.keyLight.intensity = 2.1;
      this.cyanRim.intensity = 42;
      this.amberAccent.intensity = 28;
      this.particleMat.color.setHex(0x0284c7);
      this.particleMat.blending = THREE.NormalBlending;
      this.particleMat.opacity = 0.42;
      this.shieldMat.blending = THREE.NormalBlending;
      this.shieldMat.uniforms.uBaseOpacity.value = 0.62;
    } else {
      this.scene.fog.color.setHex(0x04070e);
      this.scene.fog.density = 0.042;
      this.scene.environmentIntensity = 0.75;
      this.chassisMat.color.setHex(0x162133);
      this.chassisMat.roughness = 0.22;
      this.chassisMat.metalness = 0.9;
      this.chromeMat.color.setHex(0x9ab3cc);
      this.bandMat.color.setHex(0x0d1524);
      this.hemiLight.intensity = 0.55;
      this.keyLight.intensity = 2.6;
      this.cyanRim.intensity = 78;
      this.amberAccent.intensity = 52;
      this.particleMat.color.setHex(0x7dd3fc);
      this.particleMat.blending = THREE.AdditiveBlending;
      this.particleMat.opacity = 0.52;
      this.shieldMat.blending = THREE.AdditiveBlending;
      this.shieldMat.uniforms.uBaseOpacity.value = 0.92;
    }
    this._syncPaletteColors();
    this._syncTopologyVisuals();
  }

  setDefenseMode(mode) {
    this.defenseMode = mode;
    if (!this.available) return;
    this._markMobileDirty(3);
    this._syncPaletteColors();
    this._syncTopologyVisuals();
  }

  setSurge(active) {
    this.targetSurge = active ? 1 : 0;
    this._markMobileDirty(12);
  }

  setInteracting(active) {
    this.interacting = Boolean(active);
  }

  _syncPaletteColors() {
    if (this.targetSurge > 0.5) return;
    let hex = this.theme === 'studio' ? 0x0284c7 : 0x38e8ff;
    if (this.defenseMode === 'ids') hex = this.theme === 'studio' ? 0xd97706 : 0xffb454;
    if (this.defenseMode === 'zerotrust') hex = this.theme === 'studio' ? 0x059669 : 0x2ee59d;
    this.shieldMat.uniforms.uColor.value.setHex(hex);
    this.seedMat.color.setHex(hex);
    this.cageMat.color.setHex(hex);
    this.ringMat1.color.setHex(hex);
    this.ringMat1.emissive.setHex(hex);
  }

  setShowcaseMode(enabled) {
    this.showcaseMode = enabled;
    if (!this.available) return;
    this._markMobileDirty(3);
    this.controls.enabled = enabled;
    if (enabled) {
      this.setPreset(this.stageView === 'topology' ? 'topology' : 'overview');
    } else {
      this.stageView = 'core';
      if (this.coreGroup) this.coreGroup.visible = true;
      if (this.topologyGroup) this.topologyGroup.visible = false;
      this.cameraLerp = {
        pos: this._scaledPresetPos(CAMERA_PRESETS.overview.pos),
        target: CAMERA_PRESETS.overview.target.clone(),
      };
    }
  }

  setPreset(name) {
    if (!this.available) return;
    this._markMobileDirty(3);
    const preset = CAMERA_PRESETS[name] || CAMERA_PRESETS.overview;
    this.cameraLerp = {
      pos: this._scaledPresetPos(preset.pos),
      target: preset.target.clone(),
    };
  }

  _handlePointerMove(e) {
    this.pointer.tx = (e.clientX / window.innerWidth) * 2 - 1;
    this.pointer.ty = -(e.clientY / window.innerHeight) * 2 + 1;
  }

  _handleResize() {
    if (!this.available) return;
    const w = window.innerWidth;
    const h = window.innerHeight;
    this.camera.aspect = w / h;
    this.camera.updateProjectionMatrix();
    this.renderer.setPixelRatio(w <= 900 ? 1 : Math.min(window.devicePixelRatio || 1, 1.5));
    this.renderer.setSize(w, h);
    this._markMobileDirty(3);
  }

  _tick() {
    if (this.disposed || document.hidden) return;
    this._frameIdx++;
    // Smart idle-pause on mobile while browsing sheets for zero background GPU draw
    if (window.innerWidth <= 900 && !this.showcaseMode) {
      const hasActivity =
        this.activeArcs.length > 0 ||
        this.sparksActive > 0 ||
        this.impactStrength > 0.01 ||
        this.surgeLevel > 0.02 ||
        this._mobileDirtyFrames > 0;
      if (!hasActivity) return;
      if (this._mobileDirtyFrames > 0) {
        this._mobileDirtyFrames--;
      } else if ((this._frameIdx & 1) === 1) {
        return;
      }
    }
    // Yield GPU headroom during active window drag/resize
    if (this.interacting && (this._frameIdx & 1) === 1) return;

    this.timer.update();
    const dt = Math.min(this.timer.getDelta(), 0.05);
    const t = this.timer.getElapsed();

    // Smooth surge & impact boost interpolation
    this.surgeLevel = THREE.MathUtils.lerp(this.surgeLevel, this.targetSurge, Math.min(1, dt * 4.6));
    this.impactSpinBoost = Math.max(0, this.impactSpinBoost - dt * 2.4);
    const speedBoost = 1 + this.surgeLevel * 1.45 + this.impactSpinBoost * 0.55;

    // Stage view scale pop transition (Core-X1 <-> Cisco 3D Topology)
    if (this.stageMorph < 0.999) {
      this.stageMorph = THREE.MathUtils.lerp(this.stageMorph, 1, Math.min(1, dt * 11));
      if (this.stageMorph > 0.999) this.stageMorph = 1;
      const activeGroupObj = this.stageView === 'topology' ? this.topologyGroup : this.coreGroup;
      activeGroupObj.scale.setScalar(this.stageMorph);
    }

    // Damped micro-recoil spring on Core-X1 chassis
    const kRec = 42;
    const dampRec = 0.8;
    this.recoilVel.x = (this.recoilVel.x - this.recoilOffset.x * kRec * dt) * Math.pow(dampRec, dt * 60);
    this.recoilVel.y = (this.recoilVel.y - this.recoilOffset.y * kRec * dt) * Math.pow(dampRec, dt * 60);
    this.recoilVel.z = (this.recoilVel.z - this.recoilOffset.z * kRec * dt) * Math.pow(dampRec, dt * 60);
    this.recoilOffset.addScaledVector(this.recoilVel, dt);

    // Core & gyro kinematics
    if (this.stageView === 'topology' && this.topologyGroup?.visible) {
      this.topoNodeMap.forEach(({ mesh }, id) => {
        if (id === 'vpn-tunnel') mesh.rotation.y += dt * 0.7;
      });
      if (this.topoSelectRing) {
        const pulse = 1 + Math.sin(t * 4.2) * 0.08;
        this.topoSelectRing.scale.set(pulse, pulse, 1);
      }
      // Route glowing packet beads along active Cisco links (zero per-frame alloc)
      const activeGroup = this.failoverActive ? 'standby' : 'primary';
      const activeLinks = this.topoLinks.filter((l) => l.pathGroup === 'always' || l.pathGroup === activeGroup);
      const dummy = this._tmpDummy;
      const beadCol = this.failoverActive ? this._tmpEmerald : this._tmpCyan;
      for (let i = 0; i < this.topoBeadCount; i++) {
        const lk = activeLinks[i % activeLinks.length];
        if (!lk) continue;
        const u = (t * (0.48 + (i % 3) * 0.08) + i * 0.27) % 1;
        this._tmpVec.lerpVectors(lk.a, lk.b, u);
        dummy.position.copy(this._tmpVec);
        dummy.scale.setScalar(1);
        dummy.updateMatrix();
        this.topoBeads.setMatrixAt(i, dummy.matrix);
        this.topoBeads.setColorAt(i, lk.pathGroup === 'always' ? this._tmpCyan : beadCol);
      }
      this.topoBeads.instanceMatrix.needsUpdate = true;
      this.topoBeads.instanceColor.needsUpdate = true;
    }

    this.coreGroup.position.set(
      this.recoilOffset.x,
      Math.sin(t * 0.8) * 0.14 + this.recoilOffset.y,
      this.recoilOffset.z
    );
    this.crystalMesh.rotation.y += dt * 0.36 * speedBoost;
    this.crystalMesh.rotation.x += dt * 0.18 * speedBoost;
    this.seedMesh.rotation.y -= dt * 0.8 * speedBoost;
    this.seedMesh.scale.setScalar(1 + Math.sin(t * (2.6 + this.surgeLevel * 6)) * 0.07);
    this.cageLines.rotation.y -= dt * 0.22;
    this.gyroOuter.rotation.z += dt * 0.24 * speedBoost;
    this.gyroInner.rotation.y -= dt * 0.32 * speedBoost;
    this.particles.rotation.y = t * 0.032;

    if (!this.showcaseMode) {
      this.coreGroup.rotation.y += dt * 0.1;
    }

    // Pulse equatorial LEDs via InstancedMesh (zero allocations)
    const tmpCol = this._tmpCol;
    const baseHex = this.surgeLevel > 0.25
      ? 0xff4d6d
      : this.defenseMode === 'ids'
        ? 0xffb454
        : this.defenseMode === 'zerotrust'
          ? 0x2ee59d
          : 0x38e8ff;
    for (let i = 0; i < this.ledCount; i++) {
      const wave = 0.45 + 0.55 * Math.sin(t * (3.2 + this.surgeLevel * 6) - i * 0.52);
      tmpCol.setHex(baseHex).multiplyScalar(wave);
      this.leds.setColorAt(i, tmpCol);
    }
    this.leds.instanceColor.needsUpdate = true;

    // Shield shader uniforms
    this.impactStrength = Math.max(0, this.impactStrength - dt * 1.4);
    this.shieldMat.uniforms.uTime.value = t;
    this.shieldMat.uniforms.uSurge.value = this.surgeLevel;
    this.shieldMat.uniforms.uImpactStrength.value = this.impactStrength;
    this.shieldMat.uniforms.uImpactPoint.value.copy(this.impactPoint);

    if (this.surgeLevel > 0.05) {
      tmpCol.copy(this._tmpCyan).lerp(this._tmpCrimson, this.surgeLevel * (0.65 + 0.35 * Math.sin(t * 10)));
      this.shieldMat.uniforms.uColor.value.copy(tmpCol);
      this.seedMat.color.copy(tmpCol);
    }

    // Update attack arcs (zero allocations via this._tmpVec)
    const tmpPt = this._tmpVec;
    for (let i = this.activeArcs.length - 1; i >= 0; i--) {
      const arc = this.activeArcs[i];
      arc.progress += dt * arc.speed;

      const tail = Math.max(0, arc.progress - 0.34);
      const headT = Math.min(1, arc.progress);
      const posArr = arc.line.geometry.attributes.position.array;
      for (let k = 0; k <= arc.segs; k++) {
        const u = THREE.MathUtils.lerp(tail, headT, k / arc.segs);
        arc.curve.getPoint(u, tmpPt);
        posArr[k * 3] = tmpPt.x;
        posArr[k * 3 + 1] = tmpPt.y;
        posArr[k * 3 + 2] = tmpPt.z;
      }
      arc.line.geometry.attributes.position.needsUpdate = true;

      arc.curve.getPoint(headT, tmpPt);
      arc.head.position.copy(tmpPt);

      if (arc.progress >= 1 && !arc.impacted) {
        arc.impacted = true;
        this.impactPoint.copy(arc.endLocal).normalize();
        this.impactStrength = Math.min(1, this.impactStrength + 0.85);
        this.recoilVel.addScaledVector(this.impactPoint, -1.65);
        this.impactSpinBoost = Math.min(2.2, this.impactSpinBoost + 0.9);
        this._spawnImpactSparks(this.impactPoint, arc.head.material.color);
      }

      const fade = arc.progress > 1 ? Math.max(0, 1 - (arc.progress - 1) * 3.2) : 0.92;
      arc.line.material.opacity = fade * (this.theme === 'studio' ? 0.65 : 0.9);
      arc.head.material.opacity = fade;

      if (arc.progress >= 1.32) {
        arc.busy = false;
        arc.line.visible = false;
        arc.head.visible = false;
        this.activeArcs.splice(i, 1);
      }
    }

    // Update pre-allocated impact sparks only while alive
    if (this.sparksActive > 0 && this.sparkGeo) {
      const pos = this.sparkGeo.attributes.position.array;
      const col = this.sparkGeo.attributes.color.array;
      let alive = 0;
      const drag = Math.pow(0.92, dt * 60);
      for (let i = 0; i < this.sparkCount; i++) {
        if (this.sparkLife[i] <= 0) continue;
        this.sparkLife[i] -= dt;
        const idx = i * 3;
        if (this.sparkLife[i] <= 0) {
          pos[idx] = pos[idx + 1] = pos[idx + 2] = 0;
          col[idx] = col[idx + 1] = col[idx + 2] = 0;
          continue;
        }
        alive++;
        this.sparkVel[idx] *= drag;
        this.sparkVel[idx + 1] *= drag;
        this.sparkVel[idx + 2] *= drag;
        pos[idx] += this.sparkVel[idx] * dt;
        pos[idx + 1] += this.sparkVel[idx + 1] * dt;
        pos[idx + 2] += this.sparkVel[idx + 2] * dt;
        const fade = Math.max(0.15, Math.min(1, this.sparkLife[i] * 1.4));
        col[idx] *= 0.985;
        col[idx + 1] *= 0.985;
        col[idx + 2] *= 0.985;
        if (fade < 0.2) {
          col[idx] *= 0.85;
          col[idx + 1] *= 0.85;
          col[idx + 2] *= 0.85;
        }
      }
      this.sparkGeo.attributes.position.needsUpdate = true;
      this.sparkGeo.attributes.color.needsUpdate = true;
      if (alive === 0) {
        this.sparksActive = 0;
        this.sparkPoints.visible = false;
      }
    }

    // Camera handling
    if (this.showcaseMode) {
      if (this.cameraLerp) {
        this.camera.position.lerp(this.cameraLerp.pos, Math.min(1, dt * 7.2));
        this.controls.target.lerp(this.cameraLerp.target, Math.min(1, dt * 7.2));
        if (this.camera.position.distanceTo(this.cameraLerp.pos) < 0.04) {
          this.cameraLerp = null;
        }
      }
      this.controls.update(dt);
    } else {
      this.pointer.x = THREE.MathUtils.lerp(this.pointer.x, this.pointer.tx, Math.min(1, dt * 3.5));
      this.pointer.y = THREE.MathUtils.lerp(this.pointer.y, this.pointer.ty, Math.min(1, dt * 3.5));
      const desiredX = this.pointer.x * 1.1;
      const desiredY = 0.55 + this.pointer.y * 0.55;
      const desiredZ = 8.2;
      this.camera.position.x = THREE.MathUtils.lerp(this.camera.position.x, desiredX, Math.min(1, dt * 3));
      this.camera.position.y = THREE.MathUtils.lerp(this.camera.position.y, desiredY, Math.min(1, dt * 3));
      this.camera.position.z = THREE.MathUtils.lerp(this.camera.position.z, desiredZ, Math.min(1, dt * 3));
      this.camera.lookAt(0, 0, 0);
    }

    this.renderer.render(this.scene, this.camera);
  }

  dispose() {
    this.disposed = true;
    window.removeEventListener('resize', this._onResize);
    window.removeEventListener('pointermove', this._onPointerMove);
    this.canvas.removeEventListener('pointerdown', this._onCanvasPointerDown);
    this.canvas.removeEventListener('pointerup', this._onCanvasPointerUp);
    if (this.controls) this.controls.dispose();
    if (this.timer) this.timer.dispose();
    if (this.renderer) {
      this.renderer.setAnimationLoop(null);
      this.renderer.dispose();
    }
  }
}
