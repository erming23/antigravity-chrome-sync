/**
 * 晴空屋顶跑酷核心游戏逻辑（v2.1 静谧护眼·十倍畅玩版）
 * ------------------------------------------------------------------
 * 针对「背景眼晕」专项深度优化（v2.1）：
 * 1. 移除所有矩形阶梯建筑剪影与整像素取整跳帧（消除栅栏效应与 8~20Hz 视差剪切抖动），
 *    改用无垂直硬边的平滑曲线远山，且默认【100% 完全静止】，建立稳定的静态视觉参考系；
 *    按 V 键还可切到【纯色极简（无远景/无云朵）】或【微风轻移】。
 * 2. 关闭默认的自动昼夜明暗剧烈切换，新增并默认锁定低眩光【豆沙护眼】恒定色温，避免瞳孔频繁缩放。
 * 3. 新增【谷底柔雾缓冲层】并清空屋顶侧面的移动色块，大幅降低屋顶断崖划过屏幕底部时的明暗频闪反差。
 * 4. 全程启用 Retina 浮点亚像素抗锯齿渲染与 VSync 帧步长锁定，彻底消除 1px 跳格微抖动。
 */

// 1. 核心可调参数区
const GAME_VERSION = 'v2.1 静谧护眼畅玩版';
const LOGICAL_WIDTH = 900;
const LOGICAL_HEIGHT = 420;

const MAX_JUMPS = 2; // 支持空中二段跳
const GRAVITY = 1820; // 重力加速度（像素/秒^2）
const JUMP_VELOCITY = -655; // 一段跳初速度
const DOUBLE_JUMP_VELOCITY = -605; // 二段跳初速度
const JUMP_CUT_RATIO = 0.54; // 短按松开跳跃键时向上速度衰减比例
const DIVE_VELOCITY = 920; // 空中按↓极速下潜速度
const SLIDE_DURATION = 0.56; // 地面滑铲持续秒数
const COYOTE_TIME = 0.11; // 离开屋顶边缘后的土狼宽限时间
const JUMP_BUFFER_TIME = 0.12; // 落地前提前按键的输入缓冲时间

// 从容平顺的速度曲线
const BASE_SPEED = 268;
const MAX_SPEED = 480;
const SPEED_GAIN_PER_SEC = 4.2;
const DASH_DURATION = 2.4;
const DASH_BONUS_SPEED = 205;

const PLAYER_STAND_H = 44;
const PLAYER_SLIDE_H = 24;
const PLAYER_WIDTH = 30;

const STORAGE_KEY_BEST = 'sky_rooftop_parkour_best_v1';
const STORAGE_KEY_PREFS = 'sky_rooftop_parkour_prefs_v2_1';

// 2. 四套护眼主题调色板（新增默认低眩光「豆沙护眼」，并加入谷底柔雾缓冲色降低断崖频闪）
const THEMES = {
  mist: {
    name: '豆沙护眼',
    pageAttr: 'mist',
    skyTop: '#CDDBD7',
    skyMid: '#DAE3DF',
    valleyMist: '#93A8AC',
    horizonLine: 'rgba(62, 88, 96, 0.16)',
    celestial: '#E59866',
    isNight: false,
    cloud: 'rgba(246, 249, 247, 0.46)',
    farHill: '#BDCFD0',
    midHill: '#A7BEBF',
    abyssCloud: 'rgba(222, 232, 230, 0.35)',
    roofBodyTop: '#364B54',
    roofBodyBottom: '#2B3D45',
    roofEdge: '#60838F',
    roofSideBorder: 'rgba(96, 131, 143, 0.45)',
    chimney: '#BF5B3F',
    chimneyCap: '#233238',
    runnerBody: '#1F2E35',
    runnerHead: '#F7F9F8',
    scarf: '#E0683E',
    dust: '#E8F0EE',
  },
  day: {
    name: '晴空折纸',
    pageAttr: 'day',
    skyTop: '#CFDFEE',
    skyMid: '#E6E2D6',
    valleyMist: '#93A7BA',
    horizonLine: 'rgba(58, 82, 106, 0.15)',
    celestial: '#E8734A',
    isNight: false,
    cloud: 'rgba(251, 249, 245, 0.50)',
    farHill: '#BFD1E2',
    midHill: '#A8BFD4',
    abyssCloud: 'rgba(232, 238, 244, 0.35)',
    roofBodyTop: '#324558',
    roofBodyBottom: '#263646',
    roofEdge: '#577591',
    roofSideBorder: 'rgba(87, 117, 145, 0.45)',
    chimney: '#C4583B',
    chimneyCap: '#1E2A36',
    runnerBody: '#1D2935',
    runnerHead: '#FBF9F5',
    scarf: '#EC6A3E',
    dust: '#F2F5F8',
  },
  sunset: {
    name: '橘子黄昏',
    pageAttr: 'sunset',
    skyTop: '#C8B9D6',
    skyMid: '#ECCAB5',
    valleyMist: '#9A889B',
    horizonLine: 'rgba(76, 60, 88, 0.16)',
    celestial: '#EA6444',
    isNight: false,
    cloud: 'rgba(255, 242, 234, 0.45)',
    farHill: '#BCAAC9',
    midHill: '#A592B4',
    abyssCloud: 'rgba(238, 222, 226, 0.32)',
    roofBodyTop: '#3B344B',
    roofBodyBottom: '#2D273B',
    roofEdge: '#6E6087',
    roofSideBorder: 'rgba(110, 96, 135, 0.45)',
    chimney: '#C45D45',
    chimneyCap: '#241F30',
    runnerBody: '#241F30',
    runnerHead: '#FFF7F2',
    scarf: '#F57949',
    dust: '#F7E8DE',
  },
  night: {
    name: '静谧星夜',
    pageAttr: 'night',
    skyTop: '#182638',
    skyMid: '#243850',
    valleyMist: '#1D3045',
    horizonLine: 'rgba(148, 178, 208, 0.14)',
    celestial: '#EFE0A8',
    isNight: true,
    cloud: 'rgba(62, 88, 116, 0.30)',
    farHill: '#1E3147',
    midHill: '#243A54',
    abyssCloud: 'rgba(46, 72, 100, 0.32)',
    roofBodyTop: '#14202E',
    roofBodyBottom: '#0E1722',
    roofEdge: '#416182',
    roofSideBorder: 'rgba(65, 97, 130, 0.48)',
    chimney: '#9E4B3C',
    chimneyCap: '#0D151F',
    runnerBody: '#E4ECF4',
    runnerHead: '#FFFFFF',
    scarf: '#FF834F',
    dust: '#C8DCEF',
  },
};

// 背景防晕档位：默认完全静止远山，按 V 可切到纯色零远景或柔风微动
const COMFORT_MODES = [
  { key: 'static', label: '背景：静止远山' },
  { key: 'pure', label: '背景：纯色极简' },
  { key: 'breeze', label: '背景：微风轻移' },
];

// 配色档位：默认锁定恒定豆沙护眼色温，不再默认自动变天刺激瞳孔
const THEME_MODES = [
  { key: 'mist', label: '配色：豆沙护眼' },
  { key: 'day', label: '配色：晴空折纸' },
  { key: 'sunset', label: '配色：橘子黄昏' },
  { key: 'night', label: '配色：静谧星夜' },
  { key: 'auto', label: '配色：昼夜流转' },
];

// 3. 页面元素与高清画布初始化
const canvas = document.getElementById('game-canvas');
const ctx = canvas.getContext('2d');
const versionBadgeEl = document.getElementById('version-badge');
const scoreEl = document.getElementById('score-value');
const bestEl = document.getElementById('best-value');
const starsEl = document.getElementById('stars-value');
const comboEl = document.getElementById('combo-value');
const questTextEl = document.getElementById('quest-text');
const questFillEl = document.getElementById('quest-fill');
const dashMeterBtn = document.getElementById('btn-dash-meter');
const dashFillEl = document.getElementById('dash-fill');
const dashTextEl = document.getElementById('dash-text');

const btnComfort = document.getElementById('btn-comfort');
const btnTheme = document.getElementById('btn-theme');
const btnSound = document.getElementById('btn-sound');
const btnPause = document.getElementById('btn-pause');
const actJumpBtn = document.getElementById('act-jump');
const actSlideBtn = document.getElementById('act-slide');
const actDashBtn = document.getElementById('act-dash');

versionBadgeEl.textContent = `当前版本：${GAME_VERSION}`;

function setupHiDPICanvas() {
  const dpr = Math.min(window.devicePixelRatio || 1, 2.5);
  canvas.width = Math.round(LOGICAL_WIDTH * dpr);
  canvas.height = Math.round(LOGICAL_HEIGHT * dpr);
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
}
setupHiDPICanvas();
window.addEventListener('resize', setupHiDPICanvas);

// 4. 本地记录与偏好存储
function loadBestScore() {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY_BEST);
    const parsed = Number.parseInt(raw || '0', 10);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
  } catch {
    return 0;
  }
}

function saveBestScore(value) {
  try {
    window.localStorage.setItem(STORAGE_KEY_BEST, String(value));
  } catch {
    // 隐私模式忽略
  }
}

function loadPrefs() {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY_PREFS);
    if (!raw) return null;
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function savePrefs(prefs) {
  try {
    window.localStorage.setItem(STORAGE_KEY_PREFS, JSON.stringify(prefs));
  } catch {
    // 隐私模式忽略
  }
}

// 5. 零外部依赖 Web Audio 柔和合成音效引擎
const sfx = {
  ctx: null,
  enabled: true,
  ensure() {
    if (!this.enabled) return null;
    if (!this.ctx) {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (AudioCtx) {
        try {
          this.ctx = new AudioCtx();
        } catch {
          this.ctx = null;
        }
      }
    }
    if (this.ctx && this.ctx.state === 'suspended') {
      this.ctx.resume().catch(() => {});
    }
    return this.ctx;
  },
  tone(freqStart, freqEnd, duration, type = 'sine', gainPeak = 0.075, delay = 0) {
    const ac = this.ensure();
    if (!ac) return;
    try {
      const now = ac.currentTime + delay;
      const osc = ac.createOscillator();
      const gain = ac.createGain();
      osc.type = type;
      osc.frequency.setValueAtTime(freqStart, now);
      if (freqEnd !== freqStart) {
        osc.frequency.exponentialRampToValueAtTime(Math.max(40, freqEnd), now + duration);
      }
      gain.gain.setValueAtTime(0.0001, now);
      gain.gain.linearRampToValueAtTime(gainPeak, now + 0.012);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + duration);
      osc.connect(gain);
      gain.connect(ac.destination);
      osc.start(now);
      osc.stop(now + duration + 0.015);
    } catch {
      // 忽略音频异常
    }
  },
  jump(isDouble) {
    if (isDouble) {
      this.tone(420, 690, 0.14, 'triangle', 0.07);
      this.tone(630, 880, 0.12, 'sine', 0.048, 0.03);
    } else {
      this.tone(290, 470, 0.12, 'sine', 0.07);
    }
  },
  slide() {
    this.tone(230, 125, 0.13, 'triangle', 0.06);
  },
  star(combo) {
    const scale = [523.25, 587.33, 659.25, 783.99, 880.0, 1046.5, 1174.66, 1318.5];
    const f = scale[Math.min(scale.length - 1, Math.max(0, combo - 1))];
    this.tone(f, f * 1.04, 0.13, 'sine', 0.065);
  },
  bounce() {
    this.tone(250, 660, 0.22, 'sine', 0.085);
  },
  smash() {
    this.tone(195, 82, 0.14, 'triangle', 0.09);
    this.tone(360, 180, 0.09, 'sine', 0.048, 0.02);
  },
  powerup() {
    this.tone(523.25, 523.25, 0.11, 'sine', 0.06, 0);
    this.tone(659.25, 659.25, 0.11, 'sine', 0.06, 0.06);
    this.tone(783.99, 880, 0.18, 'sine', 0.065, 0.12);
  },
  dash() {
    this.tone(330, 660, 0.24, 'triangle', 0.08, 0);
    this.tone(495, 990, 0.26, 'sine', 0.055, 0.04);
  },
  shieldSave() {
    this.tone(392, 784, 0.26, 'sine', 0.085, 0);
    this.tone(587, 880, 0.22, 'triangle', 0.06, 0.07);
  },
  questDone() {
    [523.25, 659.25, 783.99, 1046.5].forEach((f, idx) => {
      this.tone(f, f, 0.14, 'sine', 0.06, idx * 0.065);
    });
  },
  gameOver() {
    this.tone(330, 220, 0.22, 'triangle', 0.07, 0);
    this.tone(220, 146, 0.28, 'sine', 0.065, 0.12);
  },
};

// 6. 颜色平滑插值辅助函数
function hexToRgb(hex) {
  const clean = hex.replace('#', '');
  const num = Number.parseInt(clean, 16);
  return [(num >> 16) & 255, (num >> 8) & 255, num & 255];
}

function lerpHex(hexA, hexB, t) {
  const [r1, g1, b1] = hexToRgb(hexA);
  const [r2, g2, b2] = hexToRgb(hexB);
  const r = Math.round(r1 + (r2 - r1) * t);
  const g = Math.round(g1 + (g2 - g1) * t);
  const b = Math.round(b1 + (b2 - b1) * t);
  return `rgb(${r}, ${g}, ${b})`;
}

// 7. 游戏核心运行状态对象
const savedPrefs = loadPrefs() || {};
const state = {
  mode: 'ready', // 'ready' | 'playing' | 'paused' | 'gameover'
  comfortIndex: Number.isInteger(savedPrefs.comfortIndex) ? savedPrefs.comfortIndex % COMFORT_MODES.length : 0,
  themeIndex: Number.isInteger(savedPrefs.themeIndex) ? savedPrefs.themeIndex % THEME_MODES.length : 0,
  speed: BASE_SPEED,
  distance: 0,
  distanceScore: 0,
  bonusScore: 0,
  score: 0,
  bestScore: loadBestScore(),
  starsRun: 0,
  combo: 0,
  maxCombo: 1,
  comboTimer: 0,
  windEnergy: 0,
  dashTimer: 0,
  boostTimer: 0,
  invulnTimer: 0,
  shieldCount: 0,
  magnetTimer: 0,
  doubleTimer: 0,
  elapsed: 0,
  lastTime: 0,
  prevDt: 1 / 60,
  skyOffset: 0,
  jumpBufferTimer: 0,
  coyoteTimer: 0,
  bannerToast: null,
  questLevel: 0,
  quest: null,
  clouds: [],
  nightStars: [],
  rooftops: [],
  obstacles: [],
  pads: [],
  collectibles: [],
  powerups: [],
  particles: [],
  rings: [],
  popups: [],
  player: {
    x: 155,
    y: 256,
    width: PLAYER_WIDTH,
    height: PLAYER_STAND_H,
    vy: 0,
    onGround: false,
    jumpsUsed: 0,
    runCycle: 0,
    slideTimer: 0,
    isDiving: false,
    spinAngle: 0,
    currentRoofY: 300,
  },
};

if (typeof savedPrefs.soundEnabled === 'boolean') {
  sfx.enabled = savedPrefs.soundEnabled;
}

bestEl.textContent = String(state.bestScore);

function persistCurrentPrefs() {
  savePrefs({
    comfortIndex: state.comfortIndex,
    themeIndex: state.themeIndex,
    soundEnabled: sfx.enabled,
  });
}

function getComfortKey() {
  return COMFORT_MODES[state.comfortIndex].key;
}

function syncToolbarLabels() {
  const cKey = getComfortKey();
  btnComfort.textContent = COMFORT_MODES[state.comfortIndex].label;
  btnComfort.classList.toggle('pill-btn--active', cKey === 'static' || cKey === 'pure');
  btnTheme.textContent = THEME_MODES[state.themeIndex].label;
  btnSound.textContent = sfx.enabled ? '音效：开' : '音效：关';
  btnSound.classList.toggle('pill-btn--active', sfx.enabled);
  btnPause.textContent = state.mode === 'paused' ? '继续' : '暂停';
}

// 获取当前画风配色（默认恒定色温，仅在用户主动选择 auto 时慢速过渡）
function getActivePalette() {
  const modeKey = THEME_MODES[state.themeIndex].key;
  if (modeKey !== 'auto') {
    const fixed = THEMES[modeKey];
    if (document.body.dataset.pageTheme !== fixed.pageAttr) {
      document.body.dataset.pageTheme = fixed.pageAttr;
    }
    return {
      ...fixed,
      nightAlpha: fixed.isNight ? 1 : 0,
    };
  }

  const cycleSpan = 9600; // 大幅拉长周期，若手动开启昼夜流转也极其平缓
  const sequence = [THEMES.mist, THEMES.day, THEMES.sunset, THEMES.night];
  const pos = (state.distance / cycleSpan) % sequence.length;
  const idxA = Math.floor(pos);
  const idxB = (idxA + 1) % sequence.length;
  const rawT = pos - idxA;
  const t = rawT < 0.78 ? 0 : (rawT - 0.78) / 0.22;
  const a = sequence[idxA];
  const b = sequence[idxB];
  const dominant = t > 0.5 ? b : a;
  if (document.body.dataset.pageTheme !== dominant.pageAttr) {
    document.body.dataset.pageTheme = dominant.pageAttr;
  }

  return {
    name: dominant.name,
    skyTop: lerpHex(a.skyTop, b.skyTop, t),
    skyMid: lerpHex(a.skyMid, b.skyMid, t),
    valleyMist: lerpHex(a.valleyMist, b.valleyMist, t),
    horizonLine: dominant.horizonLine,
    celestial: lerpHex(a.celestial, b.celestial, t),
    cloud: dominant.cloud,
    farHill: lerpHex(a.farHill, b.farHill, t),
    midHill: lerpHex(a.midHill, b.midHill, t),
    abyssCloud: dominant.abyssCloud,
    roofBodyTop: lerpHex(a.roofBodyTop, b.roofBodyTop, t),
    roofBodyBottom: lerpHex(a.roofBodyBottom, b.roofBodyBottom, t),
    roofEdge: lerpHex(a.roofEdge, b.roofEdge, t),
    roofSideBorder: dominant.roofSideBorder,
    chimney: lerpHex(a.chimney, b.chimney, t),
    chimneyCap: lerpHex(a.chimneyCap, b.chimneyCap, t),
    runnerBody: lerpHex(a.runnerBody, b.runnerBody, t),
    runnerHead: lerpHex(a.runnerHead, b.runnerHead, t),
    scarf: lerpHex(a.scarf, b.scarf, t),
    dust: lerpHex(a.dust, b.dust, t),
    nightAlpha: (a.isNight ? 1 - t : 0) + (b.isNight ? t : 0),
  };
}

// 8. 局内挑战小任务系统
function createNextQuest(level) {
  const templates = [
    { type: 'stars', target: 8 + level * 4, reward: 80 + level * 20, label: (c, t) => `收集 ${t} 颗折纸金星 (${c}/${t})` },
    { type: 'slides', target: 2 + Math.min(4, level), reward: 95 + level * 20, label: (c, t) => `施展 ${t} 次滑铲或速降 (${c}/${t})` },
    { type: 'smash', target: 2 + Math.min(4, level), reward: 110 + level * 25, label: (c, t) => `击碎 ${t} 个木箱或障碍 (${c}/${t})` },
    { type: 'combo', target: 6 + level * 3, reward: 100 + level * 25, label: (c, t) => `达成 ${t} 连击 (${c}/${t})` },
  ];
  const tpl = templates[level % templates.length];
  return {
    type: tpl.type,
    progress: 0,
    target: tpl.target,
    reward: tpl.reward,
    labelFn: tpl.label,
  };
}

function updateQuestHUD() {
  if (!state.quest) return;
  const q = state.quest;
  questTextEl.textContent = `${q.labelFn(q.progress, q.target)} · 奖励 +${q.reward}`;
  const pct = Math.min(100, Math.round((q.progress / q.target) * 100));
  questFillEl.style.width = `${pct}%`;
}

function advanceQuest(type, amount = 1, absoluteValue = null) {
  const q = state.quest;
  if (!q || q.type !== type) return;
  if (absoluteValue !== null) {
    q.progress = Math.max(q.progress, absoluteValue);
  } else {
    q.progress += amount;
  }
  if (q.progress >= q.target) {
    const reward = q.reward;
    state.bonusScore += reward;
    addWindEnergy(32);
    sfx.questDone();
    showBanner(`挑战达成！奖励 +${reward} 分`, '#1f8a7c');
    state.questLevel += 1;
    state.quest = createNextQuest(state.questLevel);
  }
  updateQuestHUD();
}

function showBanner(text, color = '#d9653b') {
  state.bannerToast = {
    text,
    color,
    life: 1.9,
    maxLife: 1.9,
  };
}

// 9. 连击、能量与飘字反馈
function getMultiplier() {
  if (state.combo >= 20) return 5;
  if (state.combo >= 12) return 4;
  if (state.combo >= 6) return 3;
  if (state.combo >= 3) return 2;
  return 1;
}

function registerComboAction(basePoints, label, x, y, color = '#D98A1C') {
  state.combo += 1;
  state.comboTimer = 3.4;
  if (state.combo > state.maxCombo) {
    state.maxCombo = state.combo;
  }
  advanceQuest('combo', 0, state.combo);

  const mult = getMultiplier() * (state.doubleTimer > 0 ? 2 : 1);
  const gained = basePoints * mult;
  state.bonusScore += gained;

  comboEl.textContent = `x${mult}`;
  if (label) {
    spawnPopup(`${label} +${gained}`, x, y, color);
  }
  return gained;
}

function addWindEnergy(delta) {
  if (state.dashTimer > 0) return;
  state.windEnergy = Math.min(100, Math.max(0, state.windEnergy + delta));
  syncDashHUD();
}

function syncDashHUD() {
  const pct = state.dashTimer > 0
    ? Math.round((state.dashTimer / DASH_DURATION) * 100)
    : Math.floor(state.windEnergy);
  dashFillEl.style.width = `${pct}%`;
  const ready = state.windEnergy >= 100 && state.dashTimer <= 0;
  dashTextEl.textContent = state.dashTimer > 0 ? '冲刺中' : ready ? '可释放!' : `${pct}%`;
  dashMeterBtn.classList.toggle('dash-meter--ready', ready);
  actDashBtn.disabled = !ready;
}

function spawnPopup(text, x, y, color = '#D9653B') {
  state.popups.push({
    text,
    x,
    y,
    vy: -36,
    life: 0.82,
    maxLife: 0.82,
    color,
  });
}

function emitRing(x, y, maxRadius = 36, color = 'rgba(255, 255, 255, 0.78)') {
  state.rings.push({
    x,
    y,
    radius: 6,
    maxRadius,
    life: 0.32,
    maxLife: 0.32,
    color,
  });
}

function emitParticles(x, y, count, color) {
  const comfort = getComfortKey();
  if (comfort === 'pure') return; // 纯色极简模式下零粒子干扰
  const actualCount = comfort === 'static' ? Math.min(4, Math.ceil(count * 0.45)) : count;
  for (let i = 0; i < actualCount; i += 1) {
    state.particles.push({
      x,
      y,
      vx: -45 - Math.random() * 80 + (Math.random() - 0.5) * 60,
      vy: -30 - Math.random() * 95,
      size: 2.6 + Math.random() * 3.0,
      life: 0.28 + Math.random() * 0.18,
      maxLife: 0.46,
      color,
    });
  }
}

// 10. 静谧云团与星夜微光点初始化（减少数量、柔和位置）
function initAtmosphere() {
  state.clouds = [
    { x: 110, y: 58, w: 96, speedFactor: 0.022 },
    { x: 385, y: 42, w: 112, speedFactor: 0.016 },
    { x: 640, y: 74, w: 84, speedFactor: 0.026 },
  ];

  state.nightStars = [];
  for (let i = 0; i < 18; i += 1) {
    state.nightStars.push({
      x: 35 + ((i * 131) % (LOGICAL_WIDTH - 70)),
      y: 24 + ((i * 61) % 155),
      r: 1.0 + (i % 2) * 0.5,
      alpha: 0.35 + (i % 3) * 0.15, // 恒定柔和微光，彻底取消闪烁动画
    });
  }
}

// 11. 关卡生成器（纯净屋顶、立体障碍、交互机关、折纸金星线、守护道具）
function spawnStarArc(startX, endX, startY, peakOffset, count) {
  for (let i = 0; i < count; i += 1) {
    const t = count === 1 ? 0.5 : i / (count - 1);
    const x = startX + (endX - startX) * t;
    const parabola = 4 * t * (1 - t);
    const y = startY - parabola * peakOffset;
    state.collectibles.push({
      x,
      y,
      radius: 9,
    });
  }
}

function spawnNextRooftop(prevRoof) {
  const speedRatio = Math.max(0, (state.speed - BASE_SPEED) / (MAX_SPEED - BASE_SPEED));
  const minGap = 86;
  const maxGap = Math.min(178, 106 + speedRatio * 72);
  const gap = minGap + Math.random() * (maxGap - minGap);

  const width = 255 + Math.random() * 310;
  // 更加平缓的屋顶高度起伏，减少视线上下大幅跳动
  const rawDelta = (Math.random() - 0.48) * 62;
  const clampedDelta = Math.max(-40, Math.min(46, rawDelta));
  const nextY = Math.max(254, Math.min(336, prevRoof.y + clampedDelta));
  const nextX = prevRoof.x + prevRoof.width + gap;

  const roof = {
    x: nextX,
    y: nextY,
    width,
  };
  state.rooftops.push(roof);

  // 断崖抛物线金星引导线
  if (Math.random() < 0.68) {
    const gapMidPeak = 50 + Math.random() * 22;
    const baseArcY = Math.min(prevRoof.y, nextY) - 24;
    spawnStarArc(prevRoof.x + prevRoof.width - 14, nextX + 22, baseArcY, gapMidPeak, 4);
  }

  const safeLeft = nextX + 84;
  const safeRight = nextX + width - 88;
  const usableSpan = safeRight - safeLeft;

  if (usableSpan < 70) {
    return;
  }

  const roll = Math.random();

  // 1) 弹力遮阳篷（约 18% 概率）
  if (roll < 0.18) {
    const padX = safeLeft + usableSpan * 0.25;
    state.pads.push({
      type: 'bounce',
      x: padX,
      y: nextY - 9,
      width: 48,
      height: 9,
      triggered: false,
    });
    spawnStarArc(padX + 20, padX + 220, nextY - 45, 112, 6);
    return;
  }

  // 2) 顺风加速带（约 14% 概率）
  if (roll < 0.32 && usableSpan > 110) {
    const padX = safeLeft + Math.random() * (usableSpan - 80);
    state.pads.push({
      type: 'boost',
      x: padX,
      y: nextY - 6,
      width: 78,
      height: 6,
      triggered: false,
    });
    spawnStarArc(padX + 10, padX + 120, nextY - 26, 8, 4);
    return;
  }

  // 3) 多样障碍物
  if (roll < 0.84) {
    const canBanner = state.distance > 420;
    const canVent = state.distance > 980;
    const typeRoll = Math.random();

    if (canBanner && typeRoll < 0.32) {
      const bannerW = 58;
      const bannerH = 28;
      const obsX = safeLeft + Math.random() * Math.max(10, usableSpan - bannerW);
      state.obstacles.push({
        type: 'banner',
        x: obsX,
        y: nextY - 31 - bannerH,
        roofY: nextY,
        width: bannerW,
        height: bannerH,
        broken: false,
        passedBonus: false,
      });
      spawnStarArc(obsX - 18, obsX + bannerW + 18, nextY - 15, 0, 3);
    } else if (typeRoll < 0.62) {
      const crateSize = 32;
      const obsX = safeLeft + Math.random() * Math.max(10, usableSpan - crateSize);
      state.obstacles.push({
        type: 'crate',
        x: obsX,
        y: nextY - crateSize,
        roofY: nextY,
        width: crateSize,
        height: crateSize,
        broken: false,
      });
    } else if (canVent && typeRoll < 0.80) {
      const ventW = 40;
      const ventH = 30;
      const obsX = safeLeft + Math.random() * Math.max(10, usableSpan - ventW);
      state.obstacles.push({
        type: 'vent',
        x: obsX,
        y: nextY - ventH,
        roofY: nextY,
        width: ventW,
        height: ventH,
        broken: false,
      });
      spawnStarArc(obsX - 28, obsX + ventW + 28, nextY - 28, 56, 3);
    } else {
      const obsW = 28 + Math.random() * 10;
      const obsH = 36 + Math.random() * 14;
      const obsX = safeLeft + Math.random() * Math.max(10, usableSpan - obsW);
      state.obstacles.push({
        type: 'chimney',
        x: obsX,
        y: nextY - obsH,
        roofY: nextY,
        width: obsW,
        height: obsH,
        broken: false,
      });
      if (Math.random() < 0.55) {
        spawnStarArc(obsX - 28, obsX + obsW + 28, nextY - 30, 62, 3);
      }
    }
  } else {
    const pTypes = ['shield', 'magnet', 'double'];
    const chosen = state.shieldCount === 0 && Math.random() < 0.45
      ? 'shield'
      : pTypes[Math.floor(Math.random() * pTypes.length)];
    state.powerups.push({
      type: chosen,
      x: safeLeft + usableSpan * 0.5,
      y: nextY - 38,
      radius: 13,
      collected: false,
    });
  }
}

// 12. 重置与开局初始化
function resetGame() {
  state.speed = BASE_SPEED;
  state.distance = 0;
  state.distanceScore = 0;
  state.bonusScore = 0;
  state.score = 0;
  state.starsRun = 0;
  state.combo = 0;
  state.maxCombo = 1;
  state.comboTimer = 0;
  state.windEnergy = 25;
  state.dashTimer = 0;
  state.boostTimer = 0;
  state.invulnTimer = 0;
  state.shieldCount = 0;
  state.magnetTimer = 0;
  state.doubleTimer = 0;
  state.elapsed = 0;
  state.jumpBufferTimer = 0;
  state.coyoteTimer = 0;
  state.bannerToast = null;
  state.questLevel = 0;
  state.quest = createNextQuest(0);

  state.rooftops = [];
  state.obstacles = [];
  state.pads = [];
  state.collectibles = [];
  state.powerups = [];
  state.particles = [];
  state.rings = [];
  state.popups = [];

  const firstRoof = {
    x: 30,
    y: 304,
    width: 480,
  };
  state.rooftops.push(firstRoof);

  spawnStarArc(260, 440, firstRoof.y - 24, 16, 4);

  let tail = firstRoof;
  while (tail.x + tail.width < LOGICAL_WIDTH + 460) {
    spawnNextRooftop(tail);
    tail = state.rooftops[state.rooftops.length - 1];
  }

  const p = state.player;
  p.x = 155;
  p.width = PLAYER_WIDTH;
  p.height = PLAYER_STAND_H;
  p.y = firstRoof.y - p.height;
  p.vy = 0;
  p.onGround = true;
  p.jumpsUsed = 0;
  p.runCycle = 0;
  p.slideTimer = 0;
  p.isDiving = false;
  p.spinAngle = 0;
  p.currentRoofY = firstRoof.y;

  scoreEl.textContent = '0';
  starsEl.textContent = '0';
  comboEl.textContent = 'x1';
  updateQuestHUD();
  syncDashHUD();
  syncToolbarLabels();
}

// 13. 动作触发逻辑
function executeJump(palette) {
  const p = state.player;
  if (p.slideTimer > 0) {
    p.y -= PLAYER_STAND_H - p.height;
    p.height = PLAYER_STAND_H;
    p.slideTimer = 0;
  }
  p.isDiving = false;

  const canGroundJump = p.onGround || state.coyoteTimer > 0;
  if (canGroundJump) {
    p.vy = JUMP_VELOCITY;
    p.onGround = false;
    state.coyoteTimer = 0;
    p.jumpsUsed = 1;
    p.spinAngle = 0;
    sfx.jump(false);
    emitParticles(p.x + p.width * 0.3, p.y + p.height, 5, palette.dust);
    return true;
  }

  if (p.jumpsUsed < MAX_JUMPS) {
    p.vy = DOUBLE_JUMP_VELOCITY;
    p.jumpsUsed += 1;
    p.spinAngle = 0.01;
    sfx.jump(true);
    emitRing(p.x + p.width * 0.5, p.y + p.height + 2, 34, 'rgba(255, 255, 255, 0.85)');
    emitRing(p.x + p.width * 0.5, p.y + p.height + 6, 20, 'rgba(56, 189, 248, 0.72)');
    emitParticles(p.x + p.width * 0.5, p.y + p.height, 6, palette.dust);
    return true;
  }

  return false;
}

function handleJumpPress() {
  sfx.ensure();
  if (state.mode === 'ready' || state.mode === 'gameover') {
    resetGame();
    state.mode = 'playing';
    syncToolbarLabels();
    return;
  }
  if (state.mode === 'paused') {
    togglePause();
    return;
  }

  const palette = getActivePalette();
  if (!executeJump(palette)) {
    state.jumpBufferTimer = JUMP_BUFFER_TIME;
  }
}

function handleJumpRelease() {
  if (state.mode === 'playing' && state.player.vy < -190 && !state.player.isDiving) {
    state.player.vy *= JUMP_CUT_RATIO;
  }
}

function handleSlideOrDive() {
  sfx.ensure();
  if (state.mode === 'ready') {
    resetGame();
    state.mode = 'playing';
    syncToolbarLabels();
    return;
  }
  if (state.mode !== 'playing') return;

  const p = state.player;
  if (p.onGround) {
    const isFreshSlide = p.slideTimer <= 0.05;
    p.slideTimer = SLIDE_DURATION;
    if (p.height !== PLAYER_SLIDE_H) {
      p.y += p.height - PLAYER_SLIDE_H;
      p.height = PLAYER_SLIDE_H;
    }
    if (isFreshSlide) {
      sfx.slide();
      advanceQuest('slides', 1);
      emitParticles(p.x + 4, p.y + p.height, 4, getActivePalette().dust);
    }
  } else if (!p.isDiving && state.dashTimer <= 0) {
    p.isDiving = true;
    p.vy = Math.max(p.vy, DIVE_VELOCITY);
    sfx.slide();
    advanceQuest('slides', 1);
  }
}

function triggerWindDash() {
  sfx.ensure();
  if (state.mode !== 'playing') return;
  if (state.windEnergy < 100 || state.dashTimer > 0) return;

  state.windEnergy = 0;
  state.dashTimer = DASH_DURATION;
  state.player.isDiving = false;
  state.player.vy = 0;
  sfx.dash();
  emitRing(state.player.x + state.player.width * 0.5, state.player.y + 20, 56, 'rgba(39, 168, 150, 0.85)');
  showBanner('御风冲刺！无敌破障 + 自动吸星', '#1f8a7c');
  syncDashHUD();
}

function togglePause() {
  if (state.mode === 'playing') {
    state.mode = 'paused';
  } else if (state.mode === 'paused') {
    state.mode = 'playing';
    state.lastTime = performance.now();
  }
  syncToolbarLabels();
}

// 14. 伤害判定、护盾救援与结算评级
function handleHazardHit(obs) {
  if (state.dashTimer > 0 || state.invulnTimer > 0) return;

  if (state.shieldCount > 0) {
    state.shieldCount -= 1;
    state.invulnTimer = 1.4;
    if (obs) obs.broken = true;
    sfx.shieldSave();
    emitRing(state.player.x + 15, state.player.y + 20, 52, 'rgba(56, 189, 248, 0.88)');
    spawnPopup('护盾抵挡!', state.player.x + 10, state.player.y - 10, '#0284c7');
    return;
  }

  triggerGameOver();
}

function triggerGameOver() {
  state.mode = 'gameover';
  sfx.gameOver();
  if (state.score > state.bestScore) {
    state.bestScore = state.score;
    bestEl.textContent = String(state.bestScore);
    saveBestScore(state.bestScore);
  }
  emitParticles(
    state.player.x + state.player.width * 0.5,
    state.player.y + state.player.height * 0.5,
    10,
    getActivePalette().scarf
  );
  syncToolbarLabels();
}

function getRunRank(score) {
  if (score >= 1800) return 'S+ 晴空传说';
  if (score >= 1000) return 'S 追风宗师';
  if (score >= 520) return 'A 飞檐达人';
  if (score >= 220) return 'B 屋顶行者';
  return 'C 初试身手';
}

// 15. 每帧物理、机关、收集与碰撞更新
function update(dt) {
  for (let i = state.particles.length - 1; i >= 0; i -= 1) {
    const pt = state.particles[i];
    pt.x += pt.vx * dt;
    pt.y += pt.vy * dt;
    pt.vy += 390 * dt;
    pt.life -= dt;
    if (pt.life <= 0) state.particles.splice(i, 1);
  }

  for (let i = state.rings.length - 1; i >= 0; i -= 1) {
    const r = state.rings[i];
    r.life -= dt;
    const progress = 1 - Math.max(0, r.life / r.maxLife);
    r.radius = 6 + (r.maxRadius - 6) * (1 - (1 - progress) * (1 - progress));
    if (r.life <= 0) state.rings.splice(i, 1);
  }

  for (let i = state.popups.length - 1; i >= 0; i -= 1) {
    const pop = state.popups[i];
    pop.y += pop.vy * dt;
    pop.life -= dt;
    if (pop.life <= 0) state.popups.splice(i, 1);
  }

  if (state.bannerToast) {
    state.bannerToast.life -= dt;
    if (state.bannerToast.life <= 0) state.bannerToast = null;
  }

  if (state.mode !== 'playing') {
    return;
  }

  const palette = getActivePalette();
  state.elapsed += dt;

  if (state.jumpBufferTimer > 0) state.jumpBufferTimer -= dt;
  if (state.coyoteTimer > 0) state.coyoteTimer -= dt;
  if (state.invulnTimer > 0) state.invulnTimer -= dt;
  if (state.magnetTimer > 0) state.magnetTimer -= dt;
  if (state.doubleTimer > 0) state.doubleTimer -= dt;
  if (state.boostTimer > 0) state.boostTimer -= dt;

  if (state.combo > 0) {
    state.comboTimer -= dt;
    if (state.comboTimer <= 0) {
      state.combo = 0;
      comboEl.textContent = state.doubleTimer > 0 ? 'x2' : 'x1';
    }
  }

  if (state.dashTimer > 0) {
    state.dashTimer -= dt;
    syncDashHUD();
    if (state.dashTimer <= 0) {
      state.dashTimer = 0;
      state.invulnTimer = Math.max(state.invulnTimer, 0.75);
      state.player.jumpsUsed = 0;
      state.player.vy = -210;
      syncDashHUD();
    }
  } else {
    addWindEnergy(dt * 2.4);
  }

  const baseCurve = Math.min(MAX_SPEED, BASE_SPEED + state.elapsed * SPEED_GAIN_PER_SEC);
  const dashAdd = state.dashTimer > 0 ? DASH_BONUS_SPEED : 0;
  const boostAdd = state.boostTimer > 0 ? 78 : 0;
  const targetSpeed = baseCurve + dashAdd + boostAdd;
  state.speed += (targetSpeed - state.speed) * Math.min(1, dt * 8);

  const moveDx = state.speed * dt;
  state.distance += moveDx;

  // 仅在「微风轻移」模式下才滚动远景与云朵，默认「静止远山」与「纯色极简」下背景 100% 稳定不动！
  if (getComfortKey() === 'breeze') {
    state.skyOffset += moveDx;
    for (const cloud of state.clouds) {
      cloud.x -= moveDx * cloud.speedFactor;
      if (cloud.x + cloud.w < -40) {
        cloud.x = LOGICAL_WIDTH + 40;
      }
    }
  }

  state.distanceScore += (moveDx / 12) * (state.doubleTimer > 0 ? 2 : 1);
  const totalScore = Math.floor(state.distanceScore) + state.bonusScore;
  if (totalScore !== state.score) {
    state.score = totalScore;
    scoreEl.textContent = String(state.score);
  }

  for (const roof of state.rooftops) roof.x -= moveDx;
  for (const obs of state.obstacles) obs.x -= moveDx;
  for (const pad of state.pads) pad.x -= moveDx;
  for (const star of state.collectibles) star.x -= moveDx;
  for (const pw of state.powerups) pw.x -= moveDx;

  state.rooftops = state.rooftops.filter((r) => r.x + r.width > -90);
  state.obstacles = state.obstacles.filter((o) => !o.broken && o.x + o.width > -90);
  state.pads = state.pads.filter((pd) => pd.x + pd.width > -90);
  state.collectibles = state.collectibles.filter((c) => !c.collected && c.x > -50);
  state.powerups = state.powerups.filter((pw) => !pw.collected && pw.x > -50);

  let tailRoof = state.rooftops[state.rooftops.length - 1];
  while (tailRoof && tailRoof.x + tailRoof.width < LOGICAL_WIDTH + 460) {
    spawnNextRooftop(tailRoof);
    tailRoof = state.rooftops[state.rooftops.length - 1];
  }

  const player = state.player;
  if (player.slideTimer > 0) {
    player.slideTimer -= dt;
    if (player.slideTimer <= 0 || !player.onGround) {
      player.slideTimer = 0;
      if (player.height !== PLAYER_STAND_H) {
        player.y -= PLAYER_STAND_H - player.height;
        player.height = PLAYER_STAND_H;
      }
    }
  }

  if (player.spinAngle > 0) {
    player.spinAngle += dt * 13.0;
    if (player.spinAngle >= Math.PI * 2) {
      player.spinAngle = 0;
    }
  }

  const wasOnGround = player.onGround;
  const prevBottom = player.y + player.height;

  if (state.dashTimer > 0) {
    const safeHoverY = Math.min(player.y, 232);
    player.y += (safeHoverY - player.y) * Math.min(1, dt * 9);
    player.vy = 0;
    player.onGround = false;
  } else {
    player.vy += GRAVITY * dt;
    player.y += player.vy * dt;
  }

  const nextBottom = player.y + player.height;

  let landed = false;
  if (state.dashTimer <= 0 && player.vy >= 0) {
    for (const roof of state.rooftops) {
      const withinX =
        player.x + player.width - 6 > roof.x && player.x + 6 < roof.x + roof.width;
      const crossedTop = prevBottom <= roof.y + 10 && nextBottom >= roof.y;
      if (withinX && crossedTop) {
        const impactVy = player.vy;
        const wasDiving = player.isDiving;
        player.y = roof.y - player.height;
        player.vy = 0;
        player.onGround = true;
        player.jumpsUsed = 0;
        player.isDiving = false;
        player.spinAngle = 0;
        player.currentRoofY = roof.y;
        landed = true;

        if (!wasOnGround && impactVy > 190) {
          emitParticles(player.x + player.width * 0.4, roof.y, 4, palette.dust);
          if (wasDiving) {
            emitRing(player.x + player.width * 0.5, roof.y, 30, 'rgba(255, 255, 255, 0.78)');
          }
        }

        if (state.jumpBufferTimer > 0) {
          state.jumpBufferTimer = 0;
          executeJump(palette);
        }
        break;
      }
    }
  }

  if (!landed) {
    if (wasOnGround && player.vy >= 0) {
      state.coyoteTimer = COYOTE_TIME;
    }
    player.onGround = false;
  } else {
    state.coyoteTimer = COYOTE_TIME;
  }

  if (player.onGround) {
    player.runCycle += dt * (state.speed * 0.03);
  }

  const pCenterX = player.x + player.width * 0.5;
  const pCenterY = player.y + player.height * 0.5;

  for (const pad of state.pads) {
    const overlapX = player.x + player.width > pad.x && player.x < pad.x + pad.width;
    const overlapY =
      player.y + player.height >= pad.y - 6 && player.y + player.height <= pad.y + pad.height + 16;
    if (overlapX && overlapY && !pad.triggered) {
      pad.triggered = true;
      if (pad.type === 'bounce') {
        const superBounce = player.isDiving;
        player.vy = superBounce ? -920 : -835;
        player.onGround = false;
        player.isDiving = false;
        player.jumpsUsed = 1;
        player.spinAngle = 0.01;
        sfx.bounce();
        emitRing(pad.x + pad.width * 0.5, pad.y, 42, 'rgba(224, 104, 62, 0.85)');
        registerComboAction(
          superBounce ? 25 : 15,
          superBounce ? '超级弹射' : '弹力飞跃',
          pad.x,
          pad.y - 18,
          '#d9653b'
        );
        addWindEnergy(16);
      } else if (pad.type === 'boost') {
        state.boostTimer = 1.65;
        sfx.powerup();
        registerComboAction(12, '顺风加速', pad.x, pad.y - 16, '#1f8a7c');
        addWindEnergy(15);
      }
    }
  }

  const magnetActive = state.magnetTimer > 0 || state.dashTimer > 0;
  const magnetRange = state.dashTimer > 0 ? 250 : 215;

  for (const star of state.collectibles) {
    if (star.collected) continue;
    const dx = pCenterX - star.x;
    const dy = pCenterY - star.y;
    const dist = Math.hypot(dx, dy);

    if (magnetActive && dist < magnetRange && dist > 1) {
      const pullSpeed = 680 * dt;
      star.x += (dx / dist) * pullSpeed;
      star.y += (dy / dist) * pullSpeed;
    }

    if (dist < star.radius + 20) {
      star.collected = true;
      state.starsRun += 1;
      starsEl.textContent = String(state.starsRun);
      registerComboAction(10, null, star.x, star.y - 8, '#d98a1c');
      sfx.star(state.combo);
      addWindEnergy(8);
      advanceQuest('stars', 1);
      emitParticles(star.x, star.y, 3, '#F2B83B');
    }
  }

  for (const pw of state.powerups) {
    if (pw.collected) continue;
    const dist = Math.hypot(pCenterX - pw.x, pCenterY - pw.y);
    if (dist < pw.radius + 22) {
      pw.collected = true;
      sfx.powerup();
      emitRing(pw.x, pw.y, 40, 'rgba(242, 184, 59, 0.85)');
      if (pw.type === 'shield') {
        state.shieldCount = 1;
        spawnPopup('获得护盾风铃!', pw.x, pw.y - 14, '#0284c7');
      } else if (pw.type === 'magnet') {
        state.magnetTimer = 8.5;
        spawnPopup('星辰磁铁 8秒!', pw.x, pw.y - 14, '#d98a1c');
      } else if (pw.type === 'double') {
        state.doubleTimer = 8.5;
        comboEl.textContent = `x${getMultiplier() * 2}`;
        spawnPopup('双倍星辉 8秒!', pw.x, pw.y - 14, '#d9653b');
      }
    }
  }

  if (player.y > LOGICAL_HEIGHT + 18) {
    if (state.shieldCount > 0) {
      state.shieldCount -= 1;
      state.invulnTimer = 1.6;
      player.y = LOGICAL_HEIGHT - 36;
      player.vy = -820;
      player.jumpsUsed = 0;
      player.isDiving = false;
      sfx.shieldSave();
      emitRing(player.x + 15, LOGICAL_HEIGHT - 16, 58, 'rgba(56, 189, 248, 0.9)');
      showBanner('护盾风铃触发！上升气流紧急救援', '#0284c7');
    } else {
      triggerGameOver();
      return;
    }
  }

  const hitPad = 4;
  for (const obs of state.obstacles) {
    if (obs.broken) continue;

    if (
      obs.type === 'banner' &&
      !obs.passedBonus &&
      obs.x + obs.width < player.x &&
      player.slideTimer > 0
    ) {
      obs.passedBonus = true;
      registerComboAction(15, '帅气滑铲', player.x + 10, player.y - 10, '#1f8a7c');
      addWindEnergy(14);
    }

    const hitX =
      player.x + player.width - hitPad > obs.x && player.x + hitPad < obs.x + obs.width;
    const hitY =
      player.y + player.height - hitPad > obs.y && player.y + hitPad < obs.y + obs.height;

    if (hitX && hitY) {
      if (state.dashTimer > 0) {
        obs.broken = true;
        sfx.smash();
        advanceQuest('smash', 1);
        registerComboAction(25, '御风破障', obs.x, obs.y - 8, '#1f8a7c');
        emitParticles(obs.x + obs.width * 0.5, obs.y + obs.height * 0.5, 6, '#F2B83B');
        continue;
      }

      if (obs.type === 'crate' && (player.slideTimer > 0 || player.isDiving)) {
        obs.broken = true;
        if (player.isDiving) {
          player.vy = -430;
          player.isDiving = false;
          player.jumpsUsed = 1;
        }
        sfx.smash();
        advanceQuest('smash', 1);
        registerComboAction(20, '击碎木箱', obs.x, obs.y - 10, '#c9823b');
        addWindEnergy(18);
        emitParticles(obs.x + 16, obs.y + 16, 6, '#D99B52');
        continue;
      }

      handleHazardHit(obs);
      if (state.mode === 'gameover') return;
    }
  }
}

// 16. 零眩晕静谧背景与纯净前景渲染管线
function drawSmoothHillLayer(baseY, amp1, amp2, phaseOffset, color) {
  ctx.fillStyle = color;
  ctx.beginPath();
  ctx.moveTo(0, LOGICAL_HEIGHT);
  // 用平缓正弦曲线生成连绵远山，无任何垂直硬边，彻底消除水平扫视时的栅栏频闪效应
  for (let x = 0; x <= LOGICAL_WIDTH + 16; x += 16) {
    const worldX = x + phaseOffset;
    const y =
      baseY -
      Math.sin(worldX * 0.0042) * amp1 -
      Math.cos(worldX * 0.0095 + 1.4) * amp2;
    ctx.lineTo(x, y);
  }
  ctx.lineTo(LOGICAL_WIDTH, LOGICAL_HEIGHT);
  ctx.closePath();
  ctx.fill();
}

function drawBackground(palette) {
  const comfort = getComfortKey();

  // 三段式柔和护眼底色：上方柔雾天空 -> 中部过渡 -> 底部深谷柔雾（避免屋顶断崖闪出刺眼亮条）
  const skyGrad = ctx.createLinearGradient(0, 0, 0, LOGICAL_HEIGHT);
  skyGrad.addColorStop(0, palette.skyTop);
  skyGrad.addColorStop(0.58, palette.skyMid);
  skyGrad.addColorStop(1, palette.valleyMist);
  ctx.fillStyle = skyGrad;
  ctx.fillRect(0, 0, LOGICAL_WIDTH, LOGICAL_HEIGHT);

  if (comfort !== 'pure') {
    // 星夜恒定微光星点（不闪烁）
    if (palette.nightAlpha > 0.04) {
      ctx.fillStyle = '#FFF5D6';
      for (const st of state.nightStars) {
        ctx.globalAlpha = palette.nightAlpha * st.alpha;
        ctx.beginPath();
        ctx.arc(st.x, st.y, st.r, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.globalAlpha = 1;
    }

    // 静止的暖阳或弯月
    ctx.fillStyle = palette.celestial;
    ctx.globalAlpha = 0.85;
    ctx.beginPath();
    ctx.arc(748, 86, 30, 0, Math.PI * 2);
    ctx.fill();
    ctx.globalAlpha = 1;
    if (palette.nightAlpha > 0.55) {
      ctx.fillStyle = palette.skyTop;
      ctx.beginPath();
      ctx.arc(759, 79, 25, 0, Math.PI * 2);
      ctx.fill();
    }

    // 柔和云团（默认静止，仅微风模式下亚像素轻移）
    ctx.fillStyle = palette.cloud;
    for (const cloud of state.clouds) {
      ctx.beginPath();
      ctx.roundRect(cloud.x, cloud.y, cloud.w, 18, 9);
      ctx.roundRect(cloud.x + cloud.w * 0.22, cloud.y - 8, cloud.w * 0.52, 16, 8);
      ctx.fill();
    }

    // 平滑远山层：默认 phaseOffset = 0（100% 静止不动！），给眼球提供绝对稳定的空间锚点
    const hillShift = comfort === 'breeze' ? state.skyOffset : 0;
    drawSmoothHillLayer(248, 18, 8, hillShift * 0.018 + 120, palette.farHill);
    drawSmoothHillLayer(278, 14, 7, hillShift * 0.036 + 420, palette.midHill);
  }

  // 静态水平视觉参考线（防眩晕水平锚点，帮助前庭-视觉系统稳定聚焦）
  ctx.strokeStyle = palette.horizonLine;
  ctx.lineWidth = 1.2;
  ctx.beginPath();
  ctx.moveTo(0, 252);
  ctx.lineTo(LOGICAL_WIDTH, 252);
  ctx.stroke();

  // 谷底静态柔雾层：柔和标示断崖深谷，同时压低断崖与屋顶的明暗跳变
  const abyssGrad = ctx.createLinearGradient(0, 320, 0, LOGICAL_HEIGHT);
  abyssGrad.addColorStop(0, 'rgba(0, 0, 0, 0)');
  abyssGrad.addColorStop(1, palette.abyssCloud);
  ctx.fillStyle = abyssGrad;
  ctx.fillRect(0, 320, LOGICAL_WIDTH, LOGICAL_HEIGHT - 320);
}

// 绘制纯净无内框频闪的屋顶（全程使用原生浮点亚像素坐标，杜绝整像素跳动）
function drawRooftopsAndPads(palette) {
  for (const roof of state.rooftops) {
    const rx = roof.x;
    const ry = roof.y;
    const rw = roof.width;
    const bodyHeight = LOGICAL_HEIGHT - ry;

    const grad = ctx.createLinearGradient(0, ry, 0, LOGICAL_HEIGHT);
    grad.addColorStop(0, palette.roofBodyTop);
    grad.addColorStop(1, palette.roofBodyBottom);
    ctx.fillStyle = grad;
    ctx.fillRect(rx, ry, rw, bodyHeight);

    // 清晰柔和的屋顶起跳边缘轮廓线（让断崖一目了然，而无需高反差背景闪光）
    ctx.strokeStyle = palette.roofSideBorder;
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(rx, LOGICAL_HEIGHT);
    ctx.lineTo(rx, ry);
    ctx.moveTo(rx + rw, ry);
    ctx.lineTo(rx + rw, LOGICAL_HEIGHT);
    ctx.stroke();

    // 屋顶檐口踏面条
    ctx.fillStyle = palette.roofEdge;
    ctx.fillRect(rx, ry, rw, 8.5);
  }

  // 屋顶交互机关（无高频滚动条纹，干净清晰）
  for (const pad of state.pads) {
    const px = pad.x;
    const py = pad.y;
    if (pad.type === 'bounce') {
      ctx.fillStyle = '#E0683E';
      ctx.beginPath();
      ctx.roundRect(px, py, pad.width, pad.height + 3, 5);
      ctx.fill();
      ctx.fillStyle = '#FFF5EB';
      ctx.fillRect(px + 11, py + 2, 7, pad.height - 2);
      ctx.fillRect(px + 29, py + 2, 7, pad.height - 2);
    } else if (pad.type === 'boost') {
      ctx.fillStyle = '#1F8A7C';
      ctx.beginPath();
      ctx.roundRect(px, py, pad.width, pad.height + 2, 3);
      ctx.fill();
      ctx.strokeStyle = '#B2F2E2';
      ctx.lineWidth = 2;
      for (let k = 0; k < 3; k += 1) {
        const cx = px + 20 + k * 20;
        ctx.beginPath();
        ctx.moveTo(cx - 5, py + 1);
        ctx.lineTo(cx, py + 4);
        ctx.lineTo(cx - 5, py + 7);
        ctx.stroke();
      }
    }
  }
}

function drawObstacles(palette) {
  for (const obs of state.obstacles) {
    if (obs.broken) continue;
    const ox = obs.x;
    const oy = obs.y;

    if (obs.type === 'chimney') {
      ctx.fillStyle = palette.chimney;
      ctx.fillRect(ox, oy + 7, obs.width, obs.height - 7);
      ctx.fillStyle = palette.chimneyCap;
      ctx.fillRect(ox - 4, oy, obs.width + 8, 8);
    } else if (obs.type === 'crate') {
      ctx.fillStyle = '#C4813D';
      ctx.beginPath();
      ctx.roundRect(ox, oy, obs.width, obs.height, 4);
      ctx.fill();
      ctx.strokeStyle = '#7A4B20';
      ctx.lineWidth = 2.2;
      ctx.strokeRect(ox + 2, oy + 2, obs.width - 4, obs.height - 4);
      ctx.beginPath();
      ctx.moveTo(ox + 5, oy + 5);
      ctx.lineTo(ox + obs.width - 5, oy + obs.height - 5);
      ctx.moveTo(ox + obs.width - 5, oy + 5);
      ctx.lineTo(ox + 5, oy + obs.height - 5);
      ctx.stroke();
    } else if (obs.type === 'vent') {
      ctx.fillStyle = '#53687A';
      ctx.beginPath();
      ctx.roundRect(ox, oy, obs.width, obs.height, 6);
      ctx.fill();
      const cx = ox + obs.width * 0.5;
      const cy = oy + obs.height * 0.5;
      ctx.fillStyle = '#243340';
      ctx.beginPath();
      ctx.arc(cx, cy, 10, 0, Math.PI * 2);
      ctx.fill();
      ctx.strokeStyle = '#C2D4E3';
      ctx.lineWidth = 2.0;
      const ang = state.elapsed * 2.8; // 大幅放缓扇叶转速，避免局部频闪
      for (let b = 0; b < 3; b += 1) {
        const a = ang + (b * Math.PI * 2) / 3;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(cx + Math.cos(a) * 7.5, cy + Math.sin(a) * 7.5);
        ctx.stroke();
      }
    } else if (obs.type === 'banner') {
      ctx.strokeStyle = palette.roofEdge;
      ctx.lineWidth = 2.8;
      ctx.beginPath();
      ctx.moveTo(ox + 4, oy + obs.height);
      ctx.lineTo(ox + 4, obs.roofY);
      ctx.moveTo(ox + obs.width - 4, oy + obs.height);
      ctx.lineTo(ox + obs.width - 4, obs.roofY);
      ctx.stroke();

      ctx.fillStyle = '#D9653B';
      ctx.beginPath();
      ctx.roundRect(ox, oy, obs.width, obs.height, 6);
      ctx.fill();
      ctx.fillStyle = '#FFF8F2';
      ctx.font = 'bold 12px "Microsoft YaHei", sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText('↓ 滑铲', ox + obs.width * 0.5, oy + 18);
    }
  }
}

// 绘制折纸金星与守护道具球（取消高频上下跳动，稳重大方）
function drawCollectiblesAndPowerups() {
  for (const star of state.collectibles) {
    if (star.collected) continue;
    drawOrigamiStar(star.x, star.y, star.radius);
  }

  for (const pw of state.powerups) {
    if (pw.collected) continue;
    const py = pw.y + Math.sin(state.elapsed * 2.2) * 2;

    const colorMap = {
      shield: { bg: 'rgba(14, 165, 233, 0.20)', stroke: '#0284c7', text: '盾' },
      magnet: { bg: 'rgba(217, 138, 28, 0.22)', stroke: '#c98012', text: '磁' },
      double: { bg: 'rgba(217, 101, 59, 0.22)', stroke: '#d9653b', text: 'x2' },
    };
    const cfg = colorMap[pw.type];
    ctx.fillStyle = cfg.bg;
    ctx.strokeStyle = cfg.stroke;
    ctx.lineWidth = 2.4;
    ctx.beginPath();
    ctx.arc(pw.x, py, pw.radius, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();

    ctx.fillStyle = cfg.stroke;
    ctx.font = 'bold 12px "Microsoft YaHei", sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText(cfg.text, pw.x, py + 4.5);
  }
}

function drawOrigamiStar(cx, cy, r) {
  ctx.save();
  ctx.translate(cx, cy);
  ctx.fillStyle = '#ECA928';
  ctx.strokeStyle = '#FFF5D6';
  ctx.lineWidth = 1.3;
  ctx.beginPath();
  for (let i = 0; i < 8; i += 1) {
    const rad = i % 2 === 0 ? r : r * 0.44;
    const angle = (i * Math.PI) / 4 - Math.PI / 2;
    const x = Math.cos(angle) * rad;
    const y = Math.sin(angle) * rad;
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  }
  ctx.closePath();
  ctx.fill();
  ctx.stroke();
  ctx.restore();
}

function drawPlayer(palette) {
  const p = state.player;
  const cx = p.x + p.width * 0.5;
  const cy = p.y + p.height * 0.5;

  // 无敌状态采用柔和呼吸透明度，取代伤眼的 12Hz 快速频闪
  if (state.invulnTimer > 0) {
    ctx.globalAlpha = 0.65 + 0.22 * Math.sin(state.elapsed * 6);
  }

  if (state.dashTimer > 0) {
    const grad = ctx.createLinearGradient(p.x - 70, cy, p.x + 15, cy);
    grad.addColorStop(0, 'rgba(31, 138, 124, 0)');
    grad.addColorStop(1, 'rgba(31, 138, 124, 0.48)');
    ctx.fillStyle = grad;
    ctx.beginPath();
    ctx.roundRect(p.x - 70, p.y + 4, 86, p.height - 8, 14);
    ctx.fill();
  }

  ctx.save();
  ctx.translate(cx, cy);
  if (p.spinAngle > 0 && p.slideTimer <= 0) {
    ctx.rotate(p.spinAngle);
  }

  if (p.slideTimer > 0) {
    ctx.strokeStyle = palette.scarf;
    ctx.lineWidth = 5;
    ctx.lineCap = 'round';
    ctx.beginPath();
    ctx.moveTo(-4, -4);
    ctx.quadraticCurveTo(-20, -8, -32, -3);
    ctx.stroke();

    ctx.fillStyle = palette.runnerBody;
    ctx.beginPath();
    ctx.roundRect(-14, -3, 28, 13, 6);
    ctx.fill();

    ctx.fillStyle = palette.runnerHead;
    ctx.strokeStyle = palette.runnerBody;
    ctx.lineWidth = 2.3;
    ctx.beginPath();
    ctx.arc(8, -6, 7.5, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
  } else {
    const localTop = -p.height * 0.5;
    const localBottom = p.height * 0.5;

    ctx.strokeStyle = state.doubleTimer > 0 ? '#ECA928' : palette.scarf;
    ctx.lineWidth = 5;
    ctx.lineCap = 'round';
    ctx.beginPath();
    ctx.moveTo(-4, localTop + 17);
    const wave = Math.sin(state.elapsed * 6.5) * 3.2;
    ctx.quadraticCurveTo(-18, localTop + 14 + wave, -28, localTop + 19 - wave * 0.35);
    ctx.stroke();

    const swing = p.onGround ? Math.sin(p.runCycle) * 7.0 : 4.5;
    ctx.strokeStyle = palette.runnerBody;
    ctx.lineWidth = 5;
    ctx.beginPath();
    ctx.moveTo(-2, localTop + 30);
    ctx.lineTo(-3 + swing, localBottom);
    ctx.moveTo(2, localTop + 30);
    ctx.lineTo(3 - swing, localBottom);
    ctx.stroke();

    ctx.fillStyle = palette.runnerBody;
    ctx.beginPath();
    ctx.roundRect(-p.width * 0.5 + 6, localTop + 14, p.width - 12, 20, 5);
    ctx.fill();

    ctx.fillStyle = palette.runnerHead;
    ctx.strokeStyle = palette.runnerBody;
    ctx.lineWidth = 2.5;
    ctx.beginPath();
    ctx.arc(2, localTop + 8, 8, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
  }
  ctx.restore();
  ctx.globalAlpha = 1;

  if (state.shieldCount > 0) {
    ctx.strokeStyle = 'rgba(2, 132, 199, 0.78)';
    ctx.fillStyle = 'rgba(56, 189, 248, 0.11)';
    ctx.lineWidth = 2.2;
    ctx.beginPath();
    ctx.arc(cx, cy, 27, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
  }

  if (state.magnetTimer > 0) {
    ctx.strokeStyle = 'rgba(217, 138, 28, 0.52)';
    ctx.lineWidth = 1.8;
    ctx.setLineDash([5, 5]);
    ctx.beginPath();
    ctx.arc(cx, cy, 32, 0, Math.PI * 2);
    ctx.stroke();
    ctx.setLineDash([]);
  }
}

function drawEffectsAndHUDCanvas() {
  for (const r of state.rings) {
    ctx.globalAlpha = Math.max(0, r.life / r.maxLife);
    ctx.strokeStyle = r.color;
    ctx.lineWidth = 2.8;
    ctx.beginPath();
    ctx.arc(r.x, r.y, r.radius, 0, Math.PI * 2);
    ctx.stroke();
  }

  for (const pt of state.particles) {
    ctx.globalAlpha = Math.max(0, pt.life / pt.maxLife);
    ctx.fillStyle = pt.color;
    ctx.fillRect(pt.x, pt.y, pt.size, pt.size);
  }
  ctx.globalAlpha = 1;

  ctx.textAlign = 'center';
  for (const pop of state.popups) {
    ctx.globalAlpha = Math.min(1, (pop.life / pop.maxLife) * 1.3);
    ctx.font = 'bold 14px "Microsoft YaHei", sans-serif';
    ctx.fillStyle = pop.color;
    ctx.fillText(pop.text, pop.x, pop.y);
  }
  ctx.globalAlpha = 1;

  let badgeX = 16;
  const activeBuffs = [];
  if (state.shieldCount > 0) activeBuffs.push({ text: '护盾守护中', color: '#0284c7' });
  if (state.magnetTimer > 0) activeBuffs.push({ text: `磁铁 ${state.magnetTimer.toFixed(1)}s`, color: '#b45309' });
  if (state.doubleTimer > 0) activeBuffs.push({ text: `双倍得分 ${state.doubleTimer.toFixed(1)}s`, color: '#d9653b' });
  if (state.dashTimer > 0) activeBuffs.push({ text: `御风冲刺 ${state.dashTimer.toFixed(1)}s`, color: '#0f766e' });

  for (const bf of activeBuffs) {
    ctx.fillStyle = 'rgba(248, 250, 249, 0.88)';
    ctx.beginPath();
    ctx.roundRect(badgeX, 14, 108, 24, 12);
    ctx.fill();
    ctx.fillStyle = bf.color;
    ctx.font = 'bold 12px "Microsoft YaHei", sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText(bf.text, badgeX + 54, 30);
    badgeX += 116;
  }

  if (state.bannerToast) {
    const bt = state.bannerToast;
    const alpha = Math.min(1, bt.life * 2.5);
    ctx.globalAlpha = alpha;
    ctx.fillStyle = 'rgba(248, 250, 249, 0.92)';
    ctx.beginPath();
    ctx.roundRect(LOGICAL_WIDTH * 0.5 - 165, 16, 330, 32, 16);
    ctx.fill();
    ctx.fillStyle = bt.color;
    ctx.font = 'bold 14px "Microsoft YaHei", sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText(bt.text, LOGICAL_WIDTH * 0.5, 37);
    ctx.globalAlpha = 1;
  }
}

function drawOverlay(title, line1, line2, actionHint) {
  ctx.fillStyle = 'rgba(24, 36, 44, 0.52)';
  ctx.fillRect(0, 0, LOGICAL_WIDTH, LOGICAL_HEIGHT);

  const cardW = 510;
  const cardH = 212;
  const cardX = (LOGICAL_WIDTH - cardW) * 0.5;
  const cardY = (LOGICAL_HEIGHT - cardH) * 0.5;

  ctx.fillStyle = '#F5F7F4';
  ctx.beginPath();
  ctx.roundRect(cardX, cardY, cardW, cardH, 16);
  ctx.fill();

  ctx.textAlign = 'center';
  ctx.fillStyle = '#203038';
  ctx.font = 'bold 25px "Microsoft YaHei", sans-serif';
  ctx.fillText(title, LOGICAL_WIDTH * 0.5, cardY + 50);

  ctx.fillStyle = '#4B5F68';
  ctx.font = '14.5px "Microsoft YaHei", sans-serif';
  ctx.fillText(line1, LOGICAL_WIDTH * 0.5, cardY + 90);

  ctx.fillStyle = '#1F8A7C';
  ctx.font = 'bold 14px "Microsoft YaHei", sans-serif';
  ctx.fillText(line2, LOGICAL_WIDTH * 0.5, cardY + 124);

  ctx.fillStyle = '#D9653B';
  ctx.font = 'bold 16px "Microsoft YaHei", sans-serif';
  ctx.fillText(actionHint, LOGICAL_WIDTH * 0.5, cardY + 170);
}

function render() {
  const palette = getActivePalette();
  drawBackground(palette);
  drawRooftopsAndPads(palette);
  drawObstacles(palette);
  drawCollectiblesAndPowerups();
  drawPlayer(palette);
  drawEffectsAndHUDCanvas();

  if (state.mode === 'ready') {
    drawOverlay(
      '晴空屋顶跑酷 · 静谧护眼版',
      '已启用 100% 静止远山背景 + 豆沙护眼恒定色温 + 谷底柔雾防频闪',
      '若追求极致纯粹，可随时按 V 键切换为「纯色极简（无远景）」背景',
      '按空格键 / ↑ 或点击画面立即起跑'
    );
  } else if (state.mode === 'paused') {
    drawOverlay(
      '游戏已暂停',
      `当前得分：${state.score} 分 · 本局金星：${state.starsRun} 颗`,
      '按 V 切换静止远山 / 纯色极简背景 · 按 N 切换豆沙 / 晴空 / 星夜配色',
      '按 P 键、空格键或点击画面继续奔跑'
    );
  } else if (state.mode === 'gameover') {
    const rank = getRunRank(state.score);
    drawOverlay(
      `本局得分：${state.score}（${rank}）`,
      `历史最高：${state.bestScore} 分 · 收集金星：${state.starsRun} 颗 · 最高连击：${state.maxCombo}`,
      '提示：滑铲或空中按 ↓ 可撞碎木箱，护盾风铃还能在坠崖时救你一命！',
      '按空格键 / ↑ 或点击画面再来一局'
    );
  }
}

// 17. 主循环（原生 VSync 步长 + 异常掉帧毛刺抑制，消除微抖动）
function gameLoop(timestamp) {
  if (!state.lastTime) {
    state.lastTime = timestamp;
  }
  const rawDt = Math.min(0.04, Math.max(0.001, (timestamp - state.lastTime) / 1000));
  state.lastTime = timestamp;

  // 正常 VSync 帧直接使用真实步长，仅在偶发卡顿跳变超过 6ms 时温和过渡
  const dt = Math.abs(rawDt - state.prevDt) > 0.006
    ? state.prevDt * 0.6 + rawDt * 0.4
    : rawDt;
  state.prevDt = dt;

  update(dt);
  render();
  window.requestAnimationFrame(gameLoop);
}

// 18. 交互事件绑定
function cycleComfortMode() {
  state.comfortIndex = (state.comfortIndex + 1) % COMFORT_MODES.length;
  persistCurrentPrefs();
  syncToolbarLabels();
  showBanner(`已切换至「${COMFORT_MODES[state.comfortIndex].label}」`, '#1f8a7c');
}

function cycleThemeMode() {
  state.themeIndex = (state.themeIndex + 1) % THEME_MODES.length;
  persistCurrentPrefs();
  syncToolbarLabels();
  showBanner(`已切换至「${THEME_MODES[state.themeIndex].label}」`, '#d9653b');
}

function toggleSound() {
  sfx.enabled = !sfx.enabled;
  if (sfx.enabled) sfx.powerup();
  persistCurrentPrefs();
  syncToolbarLabels();
}

window.addEventListener('keydown', (event) => {
  if (event.code === 'Space' || event.code === 'ArrowUp' || event.code === 'KeyW') {
    event.preventDefault();
    if (!event.repeat) handleJumpPress();
  } else if (event.code === 'ArrowDown' || event.code === 'KeyS') {
    event.preventDefault();
    if (!event.repeat) handleSlideOrDive();
  } else if (
    event.code === 'ShiftLeft' ||
    event.code === 'ShiftRight' ||
    event.code === 'KeyD' ||
    event.code === 'KeyE'
  ) {
    event.preventDefault();
    if (!event.repeat) triggerWindDash();
  } else if (event.code === 'KeyV' && !event.repeat) {
    cycleComfortMode();
  } else if (event.code === 'KeyN' && !event.repeat) {
    cycleThemeMode();
  } else if (event.code === 'KeyM' && !event.repeat) {
    toggleSound();
  } else if ((event.code === 'KeyP' || event.code === 'Escape') && !event.repeat) {
    togglePause();
  }
});

window.addEventListener('keyup', (event) => {
  if (event.code === 'Space' || event.code === 'ArrowUp' || event.code === 'KeyW') {
    handleJumpRelease();
  }
});

let pointerStartY = null;
let pointerSwipedDown = false;

canvas.addEventListener('pointerdown', (event) => {
  event.preventDefault();
  canvas.focus();
  if (event.button === 2) {
    handleSlideOrDive();
    return;
  }
  pointerStartY = event.clientY;
  pointerSwipedDown = false;
  handleJumpPress();
});

canvas.addEventListener('pointermove', (event) => {
  if (pointerStartY !== null && !pointerSwipedDown) {
    if (event.clientY - pointerStartY > 28) {
      pointerSwipedDown = true;
      handleSlideOrDive();
    }
  }
});

window.addEventListener('pointerup', () => {
  pointerStartY = null;
  pointerSwipedDown = false;
  handleJumpRelease();
});

canvas.addEventListener('contextmenu', (event) => {
  event.preventDefault();
});

btnComfort.addEventListener('click', cycleComfortMode);
btnTheme.addEventListener('click', cycleThemeMode);
btnSound.addEventListener('click', toggleSound);
btnPause.addEventListener('click', togglePause);
dashMeterBtn.addEventListener('click', triggerWindDash);

actJumpBtn.addEventListener('pointerdown', (e) => {
  e.preventDefault();
  handleJumpPress();
});
actJumpBtn.addEventListener('pointerup', handleJumpRelease);

actSlideBtn.addEventListener('pointerdown', (e) => {
  e.preventDefault();
  handleSlideOrDive();
});

actDashBtn.addEventListener('click', triggerWindDash);

// 启动初始化
initAtmosphere();
resetGame();
window.requestAnimationFrame(gameLoop);
