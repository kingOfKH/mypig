/**
 * StarClick 远程协助信令模块（V2 实时屏幕镜像方案 - P0 服务端）
 *
 * 职责：
 *  1. 控制码管理（被控端生成 / 控制端输码匹配）
 *  2. 协助会话管理（session 状态机 + 超时强断）
 *  3. WebSocket 信令路由（WebRTC offer/answer/ICE 转发、Action 指令转发、双向中断）
 *  4. 审计日志（脱敏）
 *
 * 铁律：
 *  - 媒体流（屏幕像素）不经本模块应用层；仅转发 WebRTC 信令字节。
 *  - cmd 仅做 session 归属校验 + 脱敏审计，不解析/不修改指令语义。
 *  - 超时由本模块定时器强制 terminate，客户端无法伪造。
 *
 * 存储：沿用项目统一的 JSON 文件 + withFileLock（与 server.js 一致），不引入新数据库依赖。
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const { WebSocketServer } = require('ws');
const { xorBase64 } = require('./crypto-util');
// 统一设备档案：设备名的唯一权威来源（与 server.js 的 HTTP 体系共用同一份数据）
// 本模块不再自持 deviceInfo 内存表——它随进程重启丢失，是"设备名莫名回退/串号"的根源。
const deviceRegistry = require('./device-registry');
// 语音通话信令状态机（独立模块：呼叫生命周期 / 扣费 / 双轨端点下发 / 未接补投）
const { createCallSignaling } = require('./call-signaling');
const callRecording = require('./call-recording');

// ---- 路径与存储 ----
const DATA_DIR = path.join(__dirname, 'data', 'remote');
const CONTROL_CODE_FILE = path.join(DATA_DIR, 'control_codes.json');
const SESSION_FILE = path.join(DATA_DIR, 'sessions.json');
const AUDIT_FILE = path.join(DATA_DIR, 'audit.json');
const SUBSCRIPTION_FILE = path.join(DATA_DIR, 'subscriptions.json');

function ensureDir() {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
}
ensureDir();

// 简单文件锁（与 server.js 同款 withFileLock 风格）
const fileLocks = new Map();
async function withFileLock(filePath, operation) {
    while (fileLocks.has(filePath)) {
        await new Promise(resolve => setTimeout(resolve, 10));
    }
    fileLocks.set(filePath, true);
    try {
        return await operation();
    } finally {
        fileLocks.delete(filePath);
    }
}

function readJson(file, def) {
    try {
        if (!fs.existsSync(file)) return def;
        const c = fs.readFileSync(file, 'utf8');
        if (!c || !c.trim()) return def;
        return JSON.parse(c);
    } catch (e) {
        logError('[remote] 读取失败', file, e);
        return def;
    }
}
function writeJson(file, data) {
    try {
        // P0 原子写：先写临时文件再 rename 覆盖（同分区 rename 原子），
        // 避免写入过程中进程崩溃/断电导致目标文件被截断、JSON 解析失败而整库归零。
        // P1 紧凑存储：去掉 2 空格缩进，体积约为原来的 1/3（对所有 JSON 文件生效，readJson 格式无关）。
        const tmp = file + '.tmp';
        fs.writeFileSync(tmp, JSON.stringify(data));
        fs.renameSync(tmp, file);
        return true;
    } catch (e) {
        logError('[remote] 写入失败', file, e);
        return false;
    }
}

// ---- 业务常量 ----
const CODE_TTL_MS = 10 * 60 * 1000;            // 控制码有效期（待命绑定码仍为 10 分钟，仅作"等待匹配"窗口）
const PLAN_LIMITS = {                           // 各套餐单次最长协助时长
    // free 为默认兜底档（当前项目无会员机制，subscriptionCache 恒为空，所有设备均落此档）。
    // 设为 Infinity 表示免费档不限时，避免所有会话被无差别强断；pro/flag 保留给未来会员体系。
    free: Infinity,
    pro: 60 * 60 * 1000,
    flag: 120 * 60 * 1000,
};
const HEARTBEAT_TIMEOUT_MS = 70 * 1000;         // 心跳 30s，超时 ~2 次判离线
const RECONNECT_GRACE_MS = 45 * 1000;          // 断线宽限期：45s 内重连则保持会话不终止
const TRUST_FILE = path.join(DATA_DIR, 'trust.json');

// ---- 积分（points）系统 ----
// 设计：服务端权威记账，余额以 JSON 文件持久化；客户端仅持有镜像用于即时展示与预检。
// 计费触发点（均在既有「成功事件」上自动执行，客户端零额外请求）：
//   ① 远程会话真正就绪（被控端推流成功 rtc.connected）→ 控制端扣 CONNECT 费（非建立会话当下）；
//   ② 信任设备指令【转发送达】即扣费（trust.cmd 转发成功当下，控制端付费），不再等回执；
//   ③ 每日签到（points.signin）→ 奖励积分。
const POINTS_DIR = path.join(DATA_DIR, 'points');
// 确保分片目录存在（DATA_DIR 已 ensureDir，子目录需自建）
try { fs.mkdirSync(POINTS_DIR, { recursive: true }); } catch (_) {}
// 2026-09-10：取消「旧 points.json → 分片」迁移。若远程服务器已存在旧单文件 points.json，
// 在此安全归档（改名 + 时间戳后缀，不删除、可回滚），避免旧数据被新分片逻辑误读或静默残留；
// 新逻辑按设备分片重新记账，视为「旧数据丢弃、新设备重新开始」。
// 关键：用全局 console 而非模块底部的 logError/logInfo，避免模块加载期 TDZ 导致的崩溃。
(function discardLegacyPointsFile() {
  const legacy = path.join(DATA_DIR, 'points.json');
  if (!fs.existsSync(legacy)) return;
  try {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    fs.renameSync(legacy, legacy + '.discarded-' + stamp);
    console.warn('[POINTS] 检测到旧单文件 points.json，已安全归档为 points.json.discarded-*；按新设备重新记账，旧余额不再生效。');
  } catch (e) {
    console.warn('[POINTS] 旧 points.json 归档失败（将忽略该文件，不影响启动）：', (e && e.message) || e);
  }
})();
const INITIAL_BALANCE = 20;   // 新设备初始赠送，保证可立即体验（须与客户端 RemoteAssistManager.POINTS_INITIAL_BALANCE 一致）
// 连续签到奖励：6 天为一周期，第 1~6 天分别奖励 5/7/10/12/15/20 积分；第 7 天回到周期第 1 天（5 积分）。
const SIGNIN_CYCLE_DAYS = 6;
const SIGNIN_REWARDS = [5, 7, 10, 12, 15, 20];   // 索引 0..5 对应周期第 1..6 天
// 连续天数（streak，含今日）→ 周期内的第几天（1..6），最少为 1
function signinCycleDayOf(streak) { const s = Math.max(1, streak | 0); return ((s - 1) % SIGNIN_CYCLE_DAYS) + 1; }
// 连续天数 → 本次签到可得积分
function signinRewardOf(streak) { return SIGNIN_REWARDS[signinCycleDayOf(streak) - 1]; }
// 昨天日期字符串（与 todayStr 同格式 YYYY-MM-DD），用于判断连续签到是否中断
function yesterdayStr() {
    const d = new Date();
    d.setDate(d.getDate() - 1);
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}
// 给定设备当前积分数据，推算「今日若签到」的预览（用于 points.update 推送客户端渲染进度）
function signinPreview(p) {
    const achieved = p.signinStreak || 0;
    if (p.signinDate === todayStr()) {
        // 今日已签：返回当前周期位置与已得奖励（canSignin=false）
        return { canSignin: false, cycleDay: signinCycleDayOf(achieved), reward: signinRewardOf(achieved) };
    }
    // 今日未签：依据上次签到日期判断是否断签，断签则重新从第 1 天计起
    const next = (p.signinDate && p.signinDate === yesterdayStr()) ? achieved + 1 : 1;
    return { canSignin: true, cycleDay: signinCycleDayOf(next), reward: signinRewardOf(next) };
}
const COST_CONNECT = 1;       // 建立一次远程会话（控制端付费）
// 信任指令统一计费（控制端付费）；所有指令默认 -1
const TRUST_CMD_PRICE = {
    location: 1,
    snapshot: 1,
    capture: 1,
    clipboard: 1,
    lockScreen: 1,
    battery: 0,
    telemetry: 0,
    // 互动指令（interact.*，每次消耗 0.1 积分）：emoji / msg / draw / image / danmaku
    'interact.emoji': 0.1,
    'interact.msg': 0.1,
    'interact.draw': 0.1,
    'interact.image': 0.1,
    'interact.danmaku': 0.1,
    // 消息撤回：免费（QQ 同款，撤回不扣积分）
    'recall': 0,
    // APP 使用限制：app.list / app.restrict 均免积分（bypass 从被控端扣费，在 trust.cmd_ack 中单独处理）
    'app.list': 0,
    'app.restrict': 0,
};
const DEFAULT_TRUST_CMD_COST = 1;

// ────────── 积分存储：按设备分片（P3） ──────────
// 旧实现为单文件 points.json，设备数增长时文件线性膨胀且每次变动全量重写（写放大）。
// 改为 data/remote/points/<deviceId-hash>.json 分片：每次只写单个设备文件，写复杂度 O(设备数)→O(1)。
// deviceId 可能含 :/@ 等文件系统非法字符，用 sha1 哈希作文件名（单向，故文件名与缓存键必须同源）。
let pointsCache = {};   // hashKeyOf(deviceId) -> 设备积分对象（懒加载：首次访问某设备才读盘/创建）
function hashKeyOf(deviceId) {
    return crypto.createHash('sha1').update(String(deviceId)).digest('hex');
}
function pointsFilePath(deviceId) {
    return path.join(POINTS_DIR, hashKeyOf(deviceId) + '.json');
}
// 2026-09-10：取消「旧 points.json → 分片」迁移；旧数据直接丢弃，按新设备重新开始（分片目录下无对应文件即视为新设备，自动给初始余额）。
// 单设备落盘（原子写由 writeJson 保证）
function savePoints(deviceId) {
    const key = hashKeyOf(deviceId);
    const p = pointsCache[key];
    if (p) writeJson(pointsFilePath(deviceId), p);
}
function todayStr() {
    const d = new Date();
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}
function getPoints(deviceId) {
    const key = hashKeyOf(deviceId);
    if (!pointsCache[key]) {
        const loaded = readJson(pointsFilePath(deviceId), null);
        if (loaded && typeof loaded === 'object') {
            if (!loaded.history) loaded.history = [];
            pointsCache[key] = loaded;
        } else {
            pointsCache[key] = { balance: INITIAL_BALANCE, signinDate: '', signinStreak: 0, totalEarned: 0, totalSpent: 0, createdAt: nowMs(), history: [] };
        }
        // 首次访问即落盘（保证分片文件存在；默认值也写，迁就旧逻辑）
        savePoints(deviceId);
    }
    // 皮肤字段兜底（积分商城 2026-10-31）：旧分片文件无此字段时补默认（JSON 只增不删）
    const p = pointsCache[key];
    if (!Array.isArray(p.ownedSkins)) p.ownedSkins = [];
    if (typeof p.equippedSkin !== 'string' || !p.equippedSkin) p.equippedSkin = 'default';
    return p;
}
/** 只读地取某设备当前装备皮肤：命中缓存或分片文件，避免 getPoints() 「首次访问即落盘」的副作用 */
function getEquippedSkin(deviceId) {
    const key = hashKeyOf(deviceId);
    const p = pointsCache[key] || readJson(pointsFilePath(deviceId), null);
    return (p && typeof p.equippedSkin === 'string' && p.equippedSkin) ? p.equippedSkin : 'default';
}
// 向设备推送最新积分状态（服务端 → 客户端，增量更新镜像）。
// 明细分页：保留最近 50 条；第 1 页发最近 20 条，第 2 页发较早的 30 条（合计 50）；
// 客户端点「查看更多」时带 page=1 拉取；50 条拉完 hasMore=false，客户端提示「只支持查看最近 50 条」。
const POINTS_PAGE_SIZE = 20;
const POINTS_PAGE2_SIZE = 30;
const POINTS_HISTORY_MAX = 50;
function pushPoints(deviceId, page) {
    const p = getPoints(deviceId);
    const prev = signinPreview(p);
    const canSignin = prev.canSignin;
    const history = Array.isArray(p.history) ? p.history : [];
    const pg = (typeof page === 'number' && page > 0) ? page : 0;
    let slice, hasMore;
    if (pg <= 0) {
        slice = history.slice(-POINTS_PAGE_SIZE);
        hasMore = history.length > POINTS_PAGE_SIZE;
    } else if (pg === 1) {
        // 保留 50 条中除去最近 20 的较早部分
        slice = history.slice(-POINTS_HISTORY_MAX, -POINTS_PAGE_SIZE);
        hasMore = false;
    } else {
        slice = [];
        hasMore = false;
    }
    relayTo(deviceId, {
            op: 'points.update',
            payload: {
                balance: p.balance,
                signinDate: p.signinDate,
                canSignin,
                signinReward: prev.reward,
                signinStreak: p.signinStreak || 0,
                signinCycleDay: prev.cycleDay,
                history: slice,
                pointsPage: pg,
                pointsHasMore: hasMore,
                pointsMax: POINTS_HISTORY_MAX,
                // 积分商城（气泡皮肤）：拥有列表与当前装备
                ownedSkins: Array.isArray(p.ownedSkins) ? p.ownedSkins : [],
                equippedSkin: p.equippedSkin || 'default'
            }
        });
}
// 记录一条积分变动（签到/扣费/后台调整），仅保留最近 50 条，用于客户端明细展示
function addHistory(deviceId, type, delta, balanceAfter, note) {
    const p = getPoints(deviceId);
    if (!Array.isArray(p.history)) p.history = [];
    p.history.push({ ts: nowMs(), type, delta, balance: balanceAfter, note: note || '' });
    if (p.history.length > 50) p.history = p.history.slice(-50);
    savePoints(deviceId);
}
// 积分变动即时通知（扣费/签到成功时推送控制端，用于 Toast 提示）
function pushNotice(deviceId, type, delta) {
    relayTo(deviceId, { op: 'points.notice', payload: { type, delta } });
}

// ── 积分商城（气泡皮肤，2026-10-31）──
// 价格表：与客户端 BubbleSkins 严格同名同价（改动必须双端同步）。
// 2026-11-01 定价：纯渐变款 5 积分；矢量装饰款统一 10 积分。
const SKIN_CATALOG = {
    // 5 积分档（2026-11-05：sunset / milk 已调至 10 积分档，见下方）
    blackgold: 5,
    // 矢量装饰款：统一 10 积分（2026-11-01 调价，原 15/20/25）
    // 2026-11-05：落日公路 sunset / 乌龙奶盖 milk 由 5 统一调整为 10（与客户端 BubbleSkins.all 同步）
    sunset: 10, milk: 10,
    // 2026-11-02：starry / neon / marble / dots 视觉不达标下架，id 不复用（客户端 BubbleSkins 同步移除）
    // 2026-11-03：galaxy（星河夜航）视觉不达标下架，id 不复用（客户端 BubbleSkins 同步移除）
    // 2026-11-06：sakura（樱花信笺 / 盛夏樱花）视觉不达标，用户明确下架删除，id 不复用（客户端 BubbleSkins 同步移除）
    // 2026-11-18：peach / mint / matcha / rose 四款纯渐变皮肤下架，id 不复用（客户端 BubbleSkins 同步移除）
    cloud: 10, honey: 10,
    // 2026-11-01 新增：粉色猪猪（角落猪脸 + 🐽 猪鼻）、热乎粑粑（恶搞款）
    pig: 10, poop: 10,
    // 2026-11-01 新增（QQ 同款经典色系，已升格为矢量装饰款 → 10 积分）
    tomato: 10, blueberry: 10, heart: 10, stars: 10,
    // 2026-11-01 第二批：角落吉祥物款（调皮猴猴 / 汤圆团团 已下架，不要再加回 id）
    fortune: 10,
};

/** 装备皮肤变更 → 广播给该设备的全部信任对端（对端缓存后渲染「对方发出的气泡」用） */
function broadcastSkin(deviceId, skinId) {
    const peers = getTrustList(deviceId);
    for (const peer of peers) {
        // 用带应用层确认的转发：对端若是「僵尸在线」(半开 TCP)，6s 收不到确认就会被
        // terminate → 触发它重连 → 连接建立时会重放一遍对端皮肤，补上这次丢掉的广播。
        // 上线重放是权威兜底，故这里确认超时无需再入队（皮肤是幂等状态而非消息）。
        relayWithDelivery(
            peer.deviceId,
            { op: 'skin.updated', payload: { deviceId, skinId } },
            () => { console.log(`[skin] ${String(peer.deviceId).slice(-8)} 未确认皮肤更新，等待其上线重放`); }
        );
    }
}
// 扣费（控制端付费），余额下限 0；扣完主动推送最新状态
function deduct(deviceId, amount, reason) {
    if (!amount || amount <= 0) return;
    const p = getPoints(deviceId);
    const before = p.balance;
    p.balance = Math.max(0, Math.round((p.balance - amount) * 10) / 10);
    p.totalSpent = (p.totalSpent || 0) + (before - p.balance);
    savePoints(deviceId);
    logInfo(`[POINTS] 扣费 device=${deviceId.slice(-8)} ${reason} -${amount} 余额=${p.balance}`);
    addHistory(deviceId, reason, -amount, p.balance);
    pushPoints(deviceId);
    pushNotice(deviceId, reason, -amount);
}

// 后台手动调整积分（管理页使用）：delta 可正（奖励）可负（扣除）；余额下限 0。
// 返回更新后的积分对象（含 balance / history），调用方据此刷新界面与明细。
function adjustPoints(deviceId, delta, note) {
    if (!deviceId) return null;
    const d = Number(delta);
    if (!Number.isFinite(d) || d === 0) return null;
    const p = getPoints(deviceId);
    const before = p.balance;
    const after = Math.max(0, Math.round((before + d) * 10) / 10);
    const applied = after - before; // 实际变动（扣除时可能被 0 下限夹断）
    if (applied > 0) p.totalEarned = (p.totalEarned || 0) + applied;
    else if (applied < 0) p.totalSpent = (p.totalSpent || 0) + (-applied);
    p.balance = after;
    savePoints(deviceId);
    addHistory(deviceId, 'admin', applied, after, note ? String(note) : '');
    logInfo(`[POINTS] 后台调整 device=${deviceId.slice(-8)} ${applied >= 0 ? '+' : ''}${applied} 备注=${note || '-'} 余额=${after}`);
    pushPoints(deviceId);
    return p;
}

// 连接费：在「会话真正就绪（被控端推流成功 rtc.connected）」时扣，而非 code.matched 当下。
// 原因：非管理设备连接在 code.matched 之后还有一道被控端「同意/拒绝」当面确认，且录屏授权/
// 起流仍可能失败；若在匹配当下即扣，被拒绝或起流失败都会白扣 1 分（服务端无退款逻辑）。
// 幂等：rtc.connected 可能因重连/重发多次到达，每个会话只扣一次。
function billConnectIfReady(session) {
    if (!session || session.connectBilled) return;
    if (session.controllerAdmin) return;   // 管理设备发起的连接豁免连接费
    session.connectBilled = true;
    deduct(session.controller, COST_CONNECT, 'connect');
}

// ---- 管理设备（仅用于管理页查询 / admin.query；不参与指令判定）----
// 设计：admin 标记由【控制端】在指令（ActionJson.admin）内携带，服务端只转发不覆盖。
// 这里的 admins.json 仅回答"这台设备是不是管理设备"，供管理页开关与 admin.query 使用。
const ADMIN_FILE = path.join(DATA_DIR, 'admins.json');
let adminCache = readJson(ADMIN_FILE, {});
function saveAdminCache() { writeJson(ADMIN_FILE, adminCache); }
function isAdmin(deviceId) { return !!(adminCache[deviceId] && adminCache[deviceId].isAdmin); }
// 「允许 APP 内自切换」：由管理页为设备开启后，该设备可在 APP 内长按「远程设备」标题
// 直接修改自己的 admins.json 管理标记（免网页登录）。标记持久化在 admins.json 条目内。
function isSelfSwitchAllowed(deviceId) { return !!(adminCache[deviceId] && adminCache[deviceId].allowSelfSwitch); }
function setSelfSwitchAllowed(deviceId, on) {
    if (!deviceId) return false;
    if (!adminCache[deviceId]) adminCache[deviceId] = {};
    adminCache[deviceId].allowSelfSwitch = !!on;
    saveAdminCache();
    // 若设备在线，推送其当前生效身份 + 自切换开关状态（客户端据此显隐长按手势）
    try {
        relayTo(deviceId, { op: 'admin.updated', payload: { isAdmin: isAdmin(deviceId), allowSelfSwitch: isSelfSwitchAllowed(deviceId) } });
    } catch (e) { /* 忽略推送失败 */ }
    return true;
}
function setAdmin(deviceId, on, by) {
    if (!deviceId) return false;
    if (!adminCache[deviceId]) adminCache[deviceId] = {};
    adminCache[deviceId].isAdmin = !!on;
    adminCache[deviceId].setAt = nowMs();
    if (by) adminCache[deviceId].setBy = by;
    saveAdminCache();
    // 权限变更即时推送：若目标设备当前在线，立即经信令通知其刷新「管理设备」身份，
    // 无需重启 APP / 重连即可在下次进入远程设备页展示管理权限可见内容（升权/降权同路径）。
    // payload 携带 allowSelfSwitch：客户端据此判定长按自切换手势是否可用。
    try {
        const pushed = relayTo(deviceId, { op: 'admin.updated', payload: { isAdmin: !!on, allowSelfSwitch: isSelfSwitchAllowed(deviceId) } });
        logInfo(`[ADMIN] 设备 ${deviceId.slice(-8)} 管理权限已变更为 ${!!on}，推送 admin.updated=${pushed}`);
    } catch (e) {
        logError('[ADMIN] 推送 admin.updated 失败', e);
    }
    return true;
}
function getAllAdmins() { return JSON.parse(JSON.stringify(adminCache)); }

// 内存态：deviceId -> 该设备的所有活动 ws 连接集合（同一设备可能同时有
//   ①前台 UI 远控页连接 ②RemoteSignalingService 常驻信令连接，二者都应计为"在线"）。
// 采用 Set 而非单值，close 时只移除自身 ws，避免常驻连接被另一条连接的关闭误删导致误判离线。
const online = new Map(); // deviceId -> Set<ws>
const sessions = new Map();
// sid -> setTimeout 句柄（设备断线后的宽限定时器，重连则取消）
const pendingDisconnects = new Map();
// deviceId -> { standby:Boolean, code:String }  被控端待命状态（授权录屏后常驻在线等待）
const standbyMap = new Map();
// 离线互动消息暂存：peerId -> [{ from, action, ts }]  对方离线时存此，上线后批量推送
const pendingInteractMsgs = new Map();
// 离线回执暂存：controllerId -> [{ payload, ts }]
// trust.cmd_ack 原本在控制端不在线时直接丢弃 → 发送方锁屏/断网期间对方解锁补展示的回执永久丢失，
// 消息永远停在「未读」。客户端的打勾按 msgId 幂等，故这里可以安全补投（重复投递无副作用）。
const pendingTrustAcks = new Map();
const PENDING_ACK_MAX = 200;        // 单设备最多暂存 200 条，防止长期离线打爆内存
const PENDING_ACK_TTL_MS = 24 * 3600 * 1000;

// ── 应用层投递确认 ──
// 背景：online Map 里「有 ws 对象」不等于「对方还能收到帧」。TCP 半开 / 客户端锁屏断网时，
// ws.send() 依然成功，但帧石沉大海；协议层 ping/pong 要 30~60s 才发现，这段窗口内：
//   · 下发的 interact.* 消息既没送到、也没进 pendingInteractMsgs，发送方收不到 offline_stored → 消息永久丢失
//   · 对端回的 trust.cmd_ack 同样被吞掉 → 发送方消息永远停在空心圆圈
// 方案：对支持能力(dv=1)的连接，下发关键帧时附带 did，客户端应用层回 trust.cmd_delivered；
// 6s 内没等到确认就按「离线」兜底：主动 terminate 僵尸连接 + 暂存待补投 + 通知发送方。
const pendingDelivery = new Map();  // did -> rec { wsList, dids, done, timer, onTimeout }
const DELIVERY_TIMEOUT_MS = 6000;
let deliverySeq = 0;
function newDeliveryId() {
    return 'd' + Date.now().toString(36) + '_' + (++deliverySeq).toString(36);
}
// 设备名统一由 device-registry 提供（持久化、跨体系唯一）；此处不再维护内存副本。
// deviceId -> 信任对象集合  { "对方deviceId": { addedAt } }  持久化于 TRUST_FILE
// 注意：信任边只存「关系」，不再冗余存对方名称——冗余副本正是历史"改名串号"bug 的温床。
let trustCache = readJson(TRUST_FILE, {});

function saveTrustCache() {
    writeJson(TRUST_FILE, trustCache);
}

// 待确认的连接请求 / 待确认的信任绑定：key = code + ':' + 发起方deviceId
const pendingTrust = new Map();
// 待扣费的信任指令费用：key = controllerId + ':' + hostId，被控端成功回执时按此扣费
const pendingTrustCost = new Map();

// 建立会话（信任直连 / 确认后直连共用）
// mode：控制端发起连接时携带的传输模式（'webrtc' | 'cs'），由控制端最终决定，被控端跟随。
// content：控制端发起连接时携带的内容源（'screen' | 'camera'），标识被控端推流内容类型。
async function establishSession(controller, host, code, tag, mode, content, admin, rmode) {
    logInfo(`[DIAG] establishSession controller=${controller} host=${host} mode=${mode} content=${content} admin=${admin} rmode=${rmode}`);
    const sidNew = genSessionId();
    const plan = getPlan(controller);
    const session = makeSession(sidNew, controller, host, code, plan, mode, content);
    // admin 由控制端在连接请求内携带（client-claimed），服务端仅透传，不覆盖。
    session.controllerAdmin = admin === true;
    // 控制语义模式（操作/观看）：控制端在连接请求内携带（'control' | 'watch'），服务端仅透传，
    // 供被控端「连接确认弹窗」在 code.matched 当下即按真实模式提示，无需等待 MODE cmd（零延迟）。
    session.rmode = (rmode === 'watch') ? 'watch' : 'control';
    sessions.set(sidNew, session);
    await persistSession(session, 'connecting');
    await audit(sidNew, controller, 'connect', `code=${code} via=${tag} mode=${session.mode} content=${session.content} admin=${session.controllerAdmin} rmode=${session.rmode}`);
    // 把选定的传输模式权威下发给两端（被控端必须跟随，控制端也以服务端下发为准消除本地竞态）
    const modeInfo = { mode: session.mode };
    // 内容源：屏幕录屏或相机实况，客户端据此决定被控端采集源与控制端 UI。
    const contentInfo = { content: session.content };
    // admin 标记：随 code.matched 透传给两端，供被控端决定自动脚本/长活投影等会话级行为（控制端下发，可信项目直接采用）。
    const adminInfo = { admin: session.controllerAdmin };
    // 控制语义模式（操作/观看）：随 code.matched 透传给被控端，供连接确认弹窗按真实模式提示（零延迟）。
    const rmodeInfo = { rmode: session.rmode };
    // MediaMTX WHIP/WHEP 端点：被控端推流用 /whip，控制端拉流用 /whep，path 同为 sid。
    // 用被控端连接到的服务端 IP 构建 base，避免 localhost 在手机上指向手机自身。
    const mtxBase = getMediamtxBaseForDevice(host);
    const mtxInfo = {
        mediamtxWhip: `${mtxBase}/${sidNew}/whip`,
        mediamtxWhep: `${mtxBase}/${sidNew}/whep`
    };
    relayTo(host, { op: 'code.matched', sid: sidNew, payload: { role: 'host', peer: controller, plan, ...modeInfo, ...contentInfo, ...adminInfo, ...rmodeInfo, ...mtxInfo } });
    relayTo(controller, { op: 'code.matched', sid: sidNew, payload: { role: 'controller', peer: host, plan, ...modeInfo, ...contentInfo, ...adminInfo, ...rmodeInfo, ...mtxInfo } });
    // 计费：连接费【不再】于此「配对成功」当下扣除，改由 billConnectIfReady() 在会话真正
    // 就绪（被控端推流成功 rtc.connected）时扣除。
    // 原因：非管理设备连接在 code.matched 之后还有一道被控端「同意/拒绝」当面确认，且录屏
    // 授权 / 起流仍可能失败；此处即扣会导致被拒绝或起流失败也白扣 1 分。管理设备依旧豁免。
    logInfo(`连接费待扣（等推流就绪）sid=${sidNew} 控制端管理设备=${session.controllerAdmin ? '是(豁免)' : '否'}`);
    logInfo(`会话建立(${tag}) sid=${sidNew} 传输模式=${session.mode} 内容源=${session.content} plan=${plan} mtx=${mtxInfo.mediamtxWhip}`);
}

// ---- 工具 ----
// 固定控制码：基于 deviceId 哈希生成稳定 6 位纯数字（000000-999999），重启服务器不丢。
// 个人/情侣场景：每台设备有唯一且永久的控制码，无需每次重启用 APP 都重新生成。
function genFixedCode(deviceId) {
    const h = crypto.createHash('sha256').update('starclick:' + deviceId).digest('hex');
    const n = parseInt(h.substring(0, 8), 16) % 1000000;
    return n.toString().padStart(6, '0');
}
function nowMs() { return Date.now(); }

// ================ 【日志系统重构：带时分秒 + 级别 + 去高频重复】 ================
// 所有 console.log/warn/error 一律走这三个包装函数，确保每条日志自带 HH:MM:SS.sss 时间戳
// 和级别标识（INFO/WARN/ERR），便于 grep + 时序对齐分析。
function pad(n, w = 2) { return String(n).padStart(w, '0'); }
function tsTag() {
    const d = new Date();
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}
const logInfo  = (...a) => console.log (`[${tsTag()}] [INFO]  `, ...a);
const logWarn  = (...a) => console.warn(`[${tsTag()}] [WARN]  `, ...a);
const logError = (...a) => console.error(`[${tsTag()}] [ERROR] `, ...a);
// 节流日志：同一 key 在 Nms 内只允许打一次（防止心跳/信令类高频日志刷屏）
const throttleMap = new Map();
function logThrottled(key, intervalMs, fn) {
    const now = nowMs();
    const last = throttleMap.get(key) || 0;
    if (now - last < intervalMs) return;
    throttleMap.set(key, now);
    fn();
}
// 高频信令 op（心跳、cmd、rtc.quality 等）白名单：超过一次/秒的不重复打印，
// 避免这些每秒 1-2 次的信令覆盖真正关键的二进制丢帧/IDR风暴日志。
const NOISY_OP_RE = /^(heartbeat|rtc\.quality|rtc\.deccap|rtc\.codec|cmd\.ack|notify\.ping|call\.quality|call\.ping|call\.pong)$/;

// ---- 订阅缓存（避免每次 code.connect 都同步读文件阻塞事件循环）----
let subscriptionCache = null;
function loadSubscriptionCache() {
    try {
        if (fs.existsSync(SUBSCRIPTION_FILE)) {
            const c = fs.readFileSync(SUBSCRIPTION_FILE, 'utf8');
            if (c && c.trim()) subscriptionCache = JSON.parse(c);
        }
    } catch (e) {
        logError('[remote] 订阅缓存加载失败', e);
    }
    if (!subscriptionCache) subscriptionCache = {};
}
loadSubscriptionCache();

function getPlan(deviceId) {
    return subscriptionCache[deviceId] || 'free';
}

function genSessionId() {
    return 'sess_' + Date.now().toString(36) + '_' + Math.random().toString(36).substring(2, 8);
}

// 内存 session 对象
function makeSession(sid, controller, host, code, plan, mode, content) {
    return {
        sessionId: sid,
        controller,          // deviceId（控制端）
        host,                // deviceId（被控端）
        code,
        plan,
        // 传输模式：由控制端发起连接时携带（'webrtc' | 'cs'），服务端作为权威下发给被控端。
        // 被控端必须无条件跟随，自己本机的后台开关不参与决策，避免两端开关不一致导致协商失败黑屏。
        mode: mode || 'cs',  // 默认自研 CS 中继（兼容旧版控制端未携带该字段）
        // 内容源：由控制端发起连接时携带（'screen' | 'camera'），标识被控端推流内容类型。
        // 'screen' 走屏幕录屏（MediaProjection）；'camera' 走相机实况（Camera2，无需录屏授权、后台静默）。
        content: content || 'screen',  // 默认屏幕
        status: 'connecting', // connecting | streaming | terminated
        startedAt: nowMs(),
        endedAt: null,
        lastActivity: nowMs(),
        limitMs: PLAN_LIMITS[plan] || PLAN_LIMITS.free,
        // 连接费是否已扣：改在「会话真正就绪（被控端推流成功）」时扣，见 billConnectIfReady
        connectBilled: false,
    };
}

function peerOf(session, deviceId) {
    if (!session) return null;
    return session.controller === deviceId ? session.host : session.controller;
}

// ---- 审计（append-only，避免每条 cmd 都 read-modify-write 整个文件阻塞事件循环）----
const AUDIT_LOG_FILE = path.join(DATA_DIR, 'audit.log');
let auditStream = null;

// 创建审计日志写入流，并挂上 error 监听。
// 关键：WriteStream 的 I/O 错误是异步以 'error' 事件抛出的，创建时的 try/catch 捕获不到；
// 若缺少 error 监听器，未捕获的 error 事件会直接 throw 并杀死 Node 进程（EBADF 崩溃根因）。
function createAuditStream() {
    try {
        auditStream = fs.createWriteStream(AUDIT_LOG_FILE, { flags: 'a' });
        auditStream.on('error', (e) => {
            logError('[remote] 审计日志写入错误', e.code, e.message);
            try { auditStream.destroy(); } catch (_) {}
            auditStream = null; // 标记失效，下次 audit 时自愈重建
        });
    } catch (e) {
        logError('[remote] 审计日志流创建失败', e);
        auditStream = null;
    }
}
createAuditStream();

async function audit(sessionId, actor, action, detail) {
    // 自愈：上次 fd 失效（如 EBADF）后 auditStream 被置空，此处重建一次
    if (!auditStream) createAuditStream();
    if (!auditStream) return;
    const line = JSON.stringify({
        sessionId,
        actor,
        action,
        detail: detail || null,
        ts: nowMs(),
    }) + '\n';
    try {
        auditStream.write(line);
    } catch (e) {
        logError('[remote] 审计写失败', e.message);
    }
}

// ---- 控制码（固定码：每台设备一个永久 6 位纯数字码，由 deviceId 派生）----
// 设计：
//  - 被控端开启"被控/待命"时，服务端登记 code -> hostId 映射（status=waiting，10 分钟窗口，
//    仅表示"当前可匹配"，过期只影响"等待中"状态，不影响码本身——码永久有效）。
//  - 控制端输码：码存在即匹配，无需随机生成；重启服务器从 JSON 恢复映射不丢。
async function createControlCode(hostId) {
    const code = genFixedCode(hostId);
    return await withFileLock(CONTROL_CODE_FILE, async () => {
        const list = readJson(CONTROL_CODE_FILE, []);
        // 清理该 host 旧记录（一个 host 同时只挂一个），再写入最新
        const filtered = list.filter(c => !(c.hostId === hostId));
        const rec = {
            code,
            hostId,
            status: 'waiting',
            createdAt: nowMs(),
            expiresAt: nowMs() + CODE_TTL_MS,
        };
        filtered.push(rec);
        writeJson(CONTROL_CODE_FILE, filtered);
        logInfo(`登记固定控制码 code=${code} host=${hostId}`);
        return rec;
    });
}

// 从持久化文件恢复所有已登记的固定控制码（重启服务器不丢映射）
function restoreControlCodes() {
    const raw = readJson(CONTROL_CODE_FILE, []);
    // 迁移清理：丢弃旧随机码方案遗留的记录（与该 hostId 的固定码不符），
    // 并按 hostId 去重，避免文件无限增长导致每次读写全量解析。
    const byHost = new Map();
    for (const rec of raw) {
        if (!rec || !rec.code || !rec.hostId) continue;
        if (rec.code !== genFixedCode(rec.hostId)) continue;
        rec.status = 'waiting';
        rec.expiresAt = nowMs() + CODE_TTL_MS;
        byHost.set(rec.hostId, rec);
    }
    const list = [...byHost.values()];
    const dropped = raw.length - list.length;
    writeJson(CONTROL_CODE_FILE, list);
    if (list.length) logInfo(`已恢复 ${list.length} 个固定控制码`);
    if (dropped > 0) logInfo(`已清理 ${dropped} 条失效/重复的旧控制码记录`);
}
restoreControlCodes();

// 只查询不占用：用于信任绑定等"仅需解析 code -> hostId"的场景。
// 不会把 status 置为 connected，避免一次绑定后该码被标记占用导致后续匹配返回 used。
async function lookupControlCode(code) {
    return await withFileLock(CONTROL_CODE_FILE, async () => {
        const list = readJson(CONTROL_CODE_FILE, []);
        const rec = list.find(c => c.code === code);
        if (!rec) return { ok: false, reason: 'not_found' };
        // 固定码永久有效：只要被控端在线待命就续期，不因过期窗口拒绝绑定
        if (rec.expiresAt < nowMs()) {
            if (standbyMap.has(rec.hostId) && standbyMap.get(rec.hostId).standby) {
                rec.expiresAt = nowMs() + CODE_TTL_MS;
                writeJson(CONTROL_CODE_FILE, list);
            } else {
                return { ok: false, reason: 'expired' };
            }
        }
        return { ok: true, rec };
    });
}

async function consumeControlCode(code) {
    return await withFileLock(CONTROL_CODE_FILE, async () => {
        const list = readJson(CONTROL_CODE_FILE, []);
        const rec = list.find(c => c.code === code);
        if (!rec) return { ok: false, reason: 'not_found' };
        if (rec.status !== 'waiting') return { ok: false, reason: 'used' };
        if (rec.expiresAt < nowMs()) {
            // 固定控制码：只要被控端当前在线且处于待命，就续期并允许连接（码本身永久有效）
            if (standbyMap.has(rec.hostId) && standbyMap.get(rec.hostId).standby) {
                rec.expiresAt = nowMs() + CODE_TTL_MS;
            } else {
                rec.status = 'expired';
                writeJson(CONTROL_CODE_FILE, list);
                return { ok: false, reason: 'expired' };
            }
        }
        rec.status = 'connected';
        writeJson(CONTROL_CODE_FILE, list);
        return { ok: true, rec };
    });
}

async function expireCode(code) {
    await withFileLock(CONTROL_CODE_FILE, async () => {
        const list = readJson(CONTROL_CODE_FILE, []);
        const rec = list.find(c => c.code === code);
        if (rec && rec.status === 'connected') {
            rec.status = 'used';
            writeJson(CONTROL_CODE_FILE, list);
        }
    });
}

// ---- 信任关系 ----
// 双向持久化：trustCache[deviceId][peerId] = { addedAt }
// 只存关系，不再存名称——名称一律在 getTrustList() 里从统一设备档案解析。
function isTrusted(a, b) {
    return !!(trustCache[a] && trustCache[a][b]);
}
function addTrust(a, b, nameA, nameB) {
    if (!trustCache[a]) trustCache[a] = {};
    if (!trustCache[b]) trustCache[b] = {};
    // 若双方此前从未建档（从未注册/上报过名称），用绑定时携带的名称补一个初始档案，
    // 保证"刚配对还没上报过名称"的设备也有名字可显示（统一档案仍可被后续上报覆盖）。
    if (!deviceRegistry.getName(a) && nameA) deviceRegistry.setName(a, nameA);
    if (!deviceRegistry.getName(b) && nameB) deviceRegistry.setName(b, nameB);
    trustCache[a][b] = { addedAt: nowMs() };
    trustCache[b][a] = { addedAt: nowMs() };
    saveTrustCache();
}
function getTrustList(deviceId) {
    const m = trustCache[deviceId] || {};
    return Object.keys(m).map(peerId => {
        // 名称唯一来源 = 统一设备档案（对端自己上报、持久化、跨体系一致）
        const canonical = deviceRegistry.getName(peerId);
        const fallback = deviceRegistry.fallbackName(peerId);
        return {
            deviceId: peerId,
            // displayName：新字段，客户端直接用它，无需再自行 deviceName.ifBlank{name} 兜底
            displayName: canonical || fallback,
            // —— 以下两个为兼容旧客户端的字段，保留下发，待老版本占比极低后再移除 ——
            name: canonical || fallback,
            deviceName: canonical || '',
            // 头像版本：客户端据此判断是否需重新拉取（命中本地缓存则零联网）
            avatarVersion: deviceRegistry.getAvatarVersion(peerId),
            // 当前装备的气泡皮肤：服务端 points 分片是权威。随信任列表下发，
            // 让「对端离线期间我换了皮肤」在对方上线拉列表时就能纠正，不只依赖 skin.updated 广播。
            skinId: getEquippedSkin(peerId),
            // 在线且处于待命状态才视为"可一键连接"
            online: online.has(peerId) && online.get(peerId).size > 0,
            standby: !!(standbyMap.get(peerId) && standbyMap.get(peerId).standby),
        };
    });
}

/**
 * 设备在线/待命状态变化时，主动把最新信任列表推给"信任了该设备"的在线对端。
 * 这样控制端进入页面后无需轮询即可实时看到对方上线/下线。
 */
function notifyTrustPeers(deviceId) {
    try {
        for (const peerId of Object.keys(trustCache)) {
            if (peerId === deviceId) continue;
            // 只推给确实信任了该设备、且当前在线的对端
            if (!trustCache[peerId] || !trustCache[peerId][deviceId]) continue;
            if (!online.has(peerId) || online.get(peerId).size === 0) continue;
            relayTo(peerId, { op: 'trust.list', payload: { list: getTrustList(peerId) } });
        }
    } catch (e) {
        logWarn('notifyTrustPeers 失败:', e && e.message);
    }
}

/**
 * 头像变更专用推送：仅给"信任了该设备"的在线对端发 avatar.updated（携带上传者 deviceId + 新版本号）。
 * 比整份 trust.list 更轻；客户端据版本号变化失效旧缓存并重拉，未变更则继续用本地缓存（不重复下载）。
 */
function notifyAvatarPeers(deviceId, version) {
    try {
        for (const peerId of Object.keys(trustCache)) {
            if (peerId === deviceId) continue;
            // 只推给确实信任了该设备、且当前在线的对端
            if (!trustCache[peerId] || !trustCache[peerId][deviceId]) continue;
            if (!online.has(peerId) || online.get(peerId).size === 0) continue;
            relayTo(peerId, { op: 'avatar.updated', payload: { deviceId, avatarVersion: version } });
        }
    } catch (e) {
        logWarn('notifyAvatarPeers 失败:', e && e.message);
    }
}

// ---- 会话落盘 ----
async function persistSession(session, statusOverride) {
    await withFileLock(SESSION_FILE, async () => {
        const list = readJson(SESSION_FILE, []);
        const idx = list.findIndex(s => s.sessionId === session.sessionId);
        const rec = {
            sessionId: session.sessionId,
            controller: session.controller,
            host: session.host,
            code: session.code,
            plan: session.plan,
            status: statusOverride || session.status,
            startedAt: session.startedAt,
            endedAt: session.endedAt,
        };
        if (idx === -1) list.push(rec); else list[idx] = rec;
        writeJson(SESSION_FILE, list);
    });
}

// ---- 强制终止（服务端驱动） ----
async function forceTerminate(sid, reason) {
    const session = sessions.get(sid);
    if (!session) return;
    if (session.status === 'terminated') return;
    session.status = 'terminated';
    session.endedAt = nowMs();
    await persistSession(session, 'terminated');
    await audit(sid, 'server', 'terminate', reason || 'server_force');

    const msg = JSON.stringify({ op: 'terminate', sid, payload: { reason: reason || 'server_force' } });
    [session.controller, session.host].forEach(peer => {
        const set = online.get(peer);
        if (!set) return;
        for (const ws of set) {
            if (ws && ws.readyState === ws.OPEN) {
                try { ws.send(msg); } catch (e) { /* ignore */ }
            }
        }
    });
    sessions.delete(sid);

    if (pendingDisconnects.has(sid)) { clearTimeout(pendingDisconnects.get(sid)); pendingDisconnects.delete(sid); }
}

// ---- 删除设备（管理页「删除设备」用） ----
/**
 * 清除某设备在远程协助体系内的全部数据与内存态（幂等，失败可重试）。
 * 顺序刻意安排：先终止会话并踢下线（切断写入源），再清理各持久化数据。
 * 注意 pointsCache 必须与分片文件同删——否则任何一次积分变动会把内存对象重新写回磁盘。
 * 返回清理摘要供管理页展示。
 */
async function purgeDevice(deviceId) {
    const summary = { kicked: false, sessionsEnded: 0, trustEdgesRemoved: 0 };
    if (!deviceId) return summary;

    // ① 终止该设备参与的进行中会话（会话终止会自行落盘并通知对端）
    const involvedSids = [];
    for (const [sid, s] of sessions) {
        if (s.controller === deviceId || s.host === deviceId) involvedSids.push(sid);
    }
    for (const sid of involvedSids) {
        try { await forceTerminate(sid, 'device_deleted'); summary.sessionsEnded++; }
        catch (e) { logWarn('[purge] 终止会话失败', sid && sid.slice(-8), e && e.message); }
    }

    // ② 踢下线：关闭该设备全部 WS 连接（客户端 App 若仍在运行，会在下次注册时重建档案——管理页已有提示）
    const conns = online.get(deviceId);
    if (conns) {
        for (const ws of conns) {
            if (ws && ws.readyState === ws.OPEN) {
                try { ws.send(JSON.stringify({ op: 'kicked', payload: { reason: 'device_deleted' } })); } catch (e) { /* ignore */ }
                try { ws.close(1000, 'device_deleted'); } catch (e) { try { ws.terminate(); } catch (_) { /* ignore */ } }
                summary.kicked = true;
            }
        }
        online.delete(deviceId);
    }

    // ③ 被控码登记：过滤该 host 的条目
    try {
        await withFileLock(CONTROL_CODE_FILE, async () => {
            const list = readJson(CONTROL_CODE_FILE, []);
            const next = list.filter(c => c.hostId !== deviceId);
            if (next.length !== list.length) writeJson(CONTROL_CODE_FILE, next);
        });
    } catch (e) { logWarn('[purge] 清理控制码失败', e && e.message); }

    // ④ 信任绑定：删本端条目 + 所有对端指向该设备的边（双向，避免对端出现幽灵设备）
    //    先收集受影响对端，删除后逐个推送 trust.removed + 最新 trust.list（客户端已有该事件处理：
    //   会立即移除本地条目并刷新列表，对端远程设备页不残留幽灵设备）
    const trustPeers = new Set(Object.keys(trustCache[deviceId] || {}));
    if (trustCache[deviceId]) {
        delete trustCache[deviceId];
        saveTrustCache();
    }
    let edges = 0;
    for (const me of Object.keys(trustCache)) {
        if (trustCache[me] && trustCache[me][deviceId]) {
            delete trustCache[me][deviceId];
            edges++;
            trustPeers.add(me);
        }
    }
    if (edges > 0) {
        summary.trustEdgesRemoved += edges;
        saveTrustCache();
    }
    for (const peer of trustPeers) {
        if (peer === deviceId) continue;
        try {
            relayTo(peer, { op: 'trust.removed', payload: { peer: deviceId } });
            relayTo(peer, { op: 'trust.list', payload: { list: getTrustList(peer) } });
        } catch (e) { /* 忽略单对端推送失败 */ }
    }

    // ⑤ 管理标记 / 自切换
    if (adminCache[deviceId]) {
        delete adminCache[deviceId];
        saveAdminCache();
    }

    // ⑥ 积分：内存缓存与分片文件同删
    delete pointsCache[hashKeyOf(deviceId)];
    try {
        const pf = pointsFilePath(deviceId);
        if (fs.existsSync(pf)) fs.unlinkSync(pf);
    } catch (e) { logWarn('[purge] 删除积分分片失败', e && e.message); }

    // ⑦ 套餐订阅
    if (subscriptionCache && subscriptionCache[deviceId] !== undefined) {
        delete subscriptionCache[deviceId];
        fs.writeFile(SUBSCRIPTION_FILE, JSON.stringify(subscriptionCache, null, 2), (e) => {
            if (e) logError('[purge] 订阅刷盘失败', e);
        });
    }

    // ⑧ 内存暂存态（离线互动消息 / 待命状态 / 待确认信任绑定）
    pendingInteractMsgs.delete(deviceId);
    pendingTrustAcks.delete(deviceId);
    standbyMap.delete(deviceId);
    for (const [key, pend] of pendingTrust) {
        if (pend && (pend.from === deviceId || pend.to === deviceId)) pendingTrust.delete(key);
    }

    // ⑨ 历史留痕：sessions.json 过滤涉及条目；audit.log 重写过滤含该设备/相关会话的行
    //    （audit 行内通常只有 sessionId，故同时按本次终止的会话 id 过滤）
    try {
        await withFileLock(SESSION_FILE, async () => {
            const list = readJson(SESSION_FILE, []);
            const next = list.filter(s => s.controller !== deviceId && s.host !== deviceId);
            if (next.length !== list.length) writeJson(SESSION_FILE, next);
        });
    } catch (e) { logWarn('[purge] 清理历史会话失败', e && e.message); }
    try {
        if (fs.existsSync(AUDIT_LOG_FILE)) {
            const raw = fs.readFileSync(AUDIT_LOG_FILE, 'utf8');
            const keywords = [deviceId, ...involvedSids].filter(Boolean);
            const kept = raw.split('\n').filter(l => l && !keywords.some(k => l.includes(k)));
            fs.writeFileSync(AUDIT_LOG_FILE, kept.length ? kept.join('\n') + '\n' : '');
        }
    } catch (e) { logWarn('[purge] 清理审计日志失败', e && e.message); }

    return summary;
}

// ---- 转发辅助 ----
function relayTo(deviceId, obj) {
    const set = online.get(deviceId);
    if (!set || set.size === 0) return false;
    let sent = false;
    for (const ws of set) {
        if (ws && ws.readyState === ws.OPEN) {
            try { ws.send(JSON.stringify(obj)); sent = true; } catch (e) { /* 忽略单连接失败，继续其余连接 */ }
        }
    }
    return sent;
}

/**
 * 需要应用层确认的转发。只有支持 dv=1 的连接会带 did 并被跟踪；
 * 老版本连接保持裸转发（不跟踪、不超时），保证渐进升级期间不误判。
 * 任一被跟踪连接回了 trust.cmd_delivered 即视为送达；全部超时才执行 onTimeout 兜底。
 */
function relayWithDelivery(deviceId, frame, onTimeout) {
    const set = online.get(deviceId);
    if (!set || set.size === 0) return false;
    const rec = { wsList: [], dids: [], done: false, timer: null, onTimeout };
    let sent = false;
    for (const ws of set) {
        if (!ws || ws.readyState !== ws.OPEN) continue;
        try {
            let out = frame;
            if (ws.deliveryCapable) {
                const did = newDeliveryId();
                rec.dids.push(did);
                rec.wsList.push(ws);
                pendingDelivery.set(did, rec);
                out = { ...frame, payload: { ...(frame.payload || {}), did } };
            }
            ws.send(JSON.stringify(out));
            sent = true;
        } catch (e) { /* 单连接失败不影响其余连接 */ }
    }
    if (rec.dids.length) {
        rec.timer = setTimeout(() => {
            if (rec.done) return;
            rec.done = true;
            for (const d of rec.dids) pendingDelivery.delete(d);
            // 主动踢掉僵尸连接：让 online 立刻清空，后续帧直接走离线分支（不再静默吞帧）
            for (const ws of rec.wsList) {
                try { ws.terminate(); } catch (e) {}
            }
            console.log(`[delivery] 未收到应用层确认，按离线兜底 device=${String(deviceId).slice(-8)} op=${frame.op}`);
            try { rec.onTimeout(); } catch (e) { console.error('[delivery] 兜底执行失败', e); }
        }, DELIVERY_TIMEOUT_MS);
    }
    return sent;
}

// ---- MediaMTX WHIP/WHEP 端点 base（客户端侧） ----
// 客户端始终走本服务的 HTTPS 反向代理 /mtx/*（见 server.js 的 proxyToMtx），享受 TLS + TOFU 证书信任，
// 无需直连 MediaMTX、也无需 MediaMTX 自身配证书。MediaMTX 实际地址由 server.js 从 MEDIAMTX_BASE 解析（内部转发用）。

// 从 WebSocket 升级请求中提取服务端可达地址（手机连接时用的 IP/域名，而非 localhost）。
function extractServerHost(req) {
    // 优先用 Host 头：客户端连接时实际使用的主机名，最可靠（支持域名+IP）
    const hostHeader = req.headers && req.headers.host;
    if (hostHeader) {
        const host = hostHeader.split(':')[0]; // 去掉端口
        if (host && host !== 'localhost' && host !== '127.0.0.1' && host !== '::1') {
            logInfo(`[MTX-BASE] 从 Host 头提取服务端地址: ${host} (完整 Host: ${hostHeader})`);
            return host;
        }
    }
    // 兜底：用 socket 本机 IP（手机连接到的网卡 IP）
    let ip = req.socket.localAddress || 'localhost';
    if (ip.startsWith('::ffff:')) ip = ip.substring(7); // 剥离 IPv4-mapped-IPv6 前缀
    if (ip === '::1') ip = 'localhost';
    logInfo(`[MTX-BASE] 从 socket.localAddress 提取服务端地址: ${ip} (Host 头: ${hostHeader || '(无)'})`);
    return ip;
}

// 为指定设备构建 mediamtx base URL：客户端连的是信令服务的 10000 端口 HTTPS（/mtx 代理），
// 优先用该设备 WebSocket 连接时记录的服务端 IP，避免 localhost 在手机上指向手机自身。
function getMediamtxBaseForDevice(deviceId) {
    const set = online.get(deviceId);
    if (set) for (const ws of set) {
        if (ws && ws.readyState === ws.OPEN && ws.serverHost) {
            return `https://${ws.serverHost}:10000/mtx`;
        }
    }
    // 兜底：仅在设备没有任何在线连接时（极端情况）；用显式配置的公网地址，否则 localhost（仅本机调试有意义）。
    const fallbackHost = process.env.PUBLIC_HOST || 'localhost';
    return `https://${fallbackHost}:10000/mtx`;
}

// ---- 认证（复用 server.js 的 deviceId token 思路） ----
// 这里采用轻量方案：WebSocket 连接时通过 query ?token=xxx&deviceId=xxx 传递；
// token 校验交由调用方提供的 verify 函数（server.js 注入），默认放行 demo。
let verifyToken = (deviceId, token) => true;

function registerVerify(fn) { verifyToken = fn; }

// ---- 主入口：在一个已存在的 http.Server 上挂载 WebSocket ----
function attach(httpServer) {

    const wss = new WebSocketServer({ server: httpServer, path: '/ws/remote' });

    // 诊断：监听 WebSocket 升级请求（TCP 连接到达服务端的最早时机）
    httpServer.on('upgrade', (req, socket, head) => {
        logInfo(`[WS-UPGRADE] 收到升级请求 url=${req.url} remote=${req.socket.remoteAddress}:${req.socket.remotePort}`);
    });

    wss.on('error', (e) => {
        logError('[WSS-ERROR] WebSocketServer 错误:', e.message, e.stack);
    });

    wss.on('connection', async (ws, req) => {
        logInfo(`[WS-CONN] 连接事件触发 remote=${req.socket.remoteAddress}:${req.socket.remotePort} url=${req.url}`);
        const url = new URL(req.url, 'http://localhost');
        const deviceId = url.searchParams.get('deviceId');
        const token = url.searchParams.get('token');
        const dname = (url.searchParams.get('dname') || '').trim();
        // dv=1：客户端支持「下发帧应用层确认」（收到带 did 的帧会回 trust.cmd_delivered）
        const deliveryCapable = url.searchParams.get('dv') === '1';

        if (!deviceId || !verifyToken(deviceId, token)) {
            logWarn(`连接被拒 unauthorized device=${deviceId && deviceId.slice(-8)} token=${token ? '***' : '(空)'}`);
            try { ws.close(4001, 'unauthorized'); } catch (e) {}
            return;
        }
        // 记录系统设备名称（设置→关于手机→设备名称，如「荣耀60SE」「妈妈的手机」），
        // 供信任列表默认展示（无需备注即可区分不同设备）
        // 上报的本机名称写入统一设备档案（持久化，进程重启不丢）。
        // 不再回填 trustCache——信任边已不存名称，读取时统一从档案解析，天然无脏数据问题。
        if (dname) {
            try {
                await deviceRegistry.setName(deviceId, dname);
            } catch (e) {
                logWarn(`[名称上报] 写入档案失败 device=${deviceId && deviceId.slice(-8)}: ${e && e.message}`);
            }
        }
        logInfo(`新 WebSocket 连接建立 device=${deviceId.slice(-8)}${dname ? ' dname=' + dname : ''} 在线=${online.size}`);

        ws.deviceId = deviceId;
        ws.serverHost = extractServerHost(req);
        ws.isAlive = true;
        ws.deliveryCapable = deliveryCapable;
        // 同一设备可有多个连接（常驻信令 + 远控页），全部计入在线集合
        if (!online.has(deviceId)) online.set(deviceId, new Set());
        online.get(deviceId).add(ws);
        // 若此前处于待命（授权录屏常驻等待），重新上线后恢复待命状态并续期控制码
        if (standbyMap.has(deviceId)) {
            const st = standbyMap.get(deviceId);
            st.ws = ws;
            createControlCode(deviceId).catch(e => logError('待命续期失败', e));
        }
        logInfo(`设备上线: ${deviceId.slice(-8)}, 在线数: ${online.size}`);
        // 通知信任对端：该设备已上线，控制端列表实时点亮
        notifyTrustPeers(deviceId);
        // 语音通话：补投离线期间的未接来电（不引入厂商推送，靠上线主动对账）
        callSignaling.onDeviceOnline(deviceId);

        // 上线皮肤对账：把该设备所有信任对端「当前装备」的皮肤重放一遍。
        // skin.updated 是一次性广播（relayTo 对离线/半开连接直接丢帧），B 断网期间 A 换皮肤
        // 后，这一帧永久丢失且 B 无从感知；但服务端 points 分片里一直保存着 A 的新皮肤。
        // 逐条复用已有 op，老客户端不用改也能被纠正。
        try {
            for (const peer of getTrustList(deviceId)) {
                const equipped = getEquippedSkin(peer.deviceId);
                ws.send(JSON.stringify({ op: 'skin.updated', payload: { deviceId: peer.deviceId, skinId: equipped } }));
            }
        } catch (e) { logError('[skin] 上线皮肤重放失败', e); }

        // 表情 catalog 引导同步：设备连接建立（含服务端重启后的自动重连）即单发一次通知，
        // 客户端收到后调用 EmojiCatalog.preload() 做 hash 增量同步（无变更时仅一次 catalog 拉取，零文件下载）。
        // 背景：管理页保存会走 broadcastEmojiCatalogUpdate 全量广播，但「直接改表情文件+重启服务端」
        // 没有这条路径，客户端只能等冷启动 preload；重启瞬间客户端尚未重连，启动时广播会落空，
        // 故改为连接建立时逐连接单发（客户端侧有 mutex 合并与 5s 节流，多连接重复通知无害）。
        try { ws.send(JSON.stringify({ op: 'emoji.catalog.update', payload: { ts: Date.now() } })); } catch (e) {}

        // 离线回执补投：该设备（控制端）离线期间对端回的 trust.cmd_ack，现在批量转发。
        // 客户端按 msgId + status=UNREAD 幂等落地，重复补投只会把对应那条打勾，不会串到别的消息。
        if (pendingTrustAcks.has(deviceId)) {
            const acks = pendingTrustAcks.get(deviceId) || [];
            pendingTrustAcks.delete(deviceId);
            const now = Date.now();
            const fresh = acks.filter(a => now - a.ts < PENDING_ACK_TTL_MS);
            if (fresh.length) {
                logInfo(`[trust.cmd_ack] 控制端 ${deviceId.slice(-8)} 上线，补投 ${fresh.length} 条离线回执`);
                for (const a of fresh) {
                    // 补投同样等应用层确认：连接刚建立可能又瞬间掉线，确认不到就重新入队，
                    // 否则「取出即删」会让这批回执彻底消失。
                    relayWithDelivery(
                        deviceId,
                        { op: 'trust.cmd_ack', payload: a.payload },
                        () => {
                            if (!pendingTrustAcks.has(deviceId)) pendingTrustAcks.set(deviceId, []);
                            const q = pendingTrustAcks.get(deviceId);
                            if (q.length < PENDING_ACK_MAX) q.push(a);
                            console.log(`[delivery] 补投回执仍未确认，重新入队 -> ${deviceId}`);
                        }
                    );
                }
            }
        }

        // 离线互动消息补投：该设备离线期间暂存的 interact.* 消息，现在批量推送
        if (pendingInteractMsgs.has(deviceId)) {
            const pending = pendingInteractMsgs.get(deviceId);
            pendingInteractMsgs.delete(deviceId);
            logInfo(`[trust.cmd] 设备 ${deviceId.slice(-8)} 上线，补投 ${pending.length} 条离线互动消息`);
            for (const msg of pending) {
                let pCost = DEFAULT_TRUST_CMD_COST, pAdmin = false, pType = '';
                try {
                    const actObj = JSON.parse(msg.action || '{}');
                    const t = actObj && actObj.type;
                    if (t && TRUST_CMD_PRICE[t] != null) pCost = TRUST_CMD_PRICE[t];
                    pAdmin = !!(actObj && actObj.admin);
                    pType = t || '';
                } catch (e) {}
                // 投递确认超时未收到时重新入队，下次上线再补投（避免「取出即删」丢消息）。
                relayWithDelivery(
                    deviceId,
                    { op: 'trust.cmd', payload: { peer: msg.from, action: msg.action } },
                    () => {
                        msg.charged = true;      // 计费只做一次，重新入队不重复扣
                        if (!pendingInteractMsgs.has(deviceId)) pendingInteractMsgs.set(deviceId, []);
                        pendingInteractMsgs.get(deviceId).push(msg);
                        console.log(`[delivery] 补投互动消息仍未确认，重新入队 -> ${deviceId}`);
                    }
                );
                // 离线暂存的消息在首次下发时未走到 forward 的扣费分支，这里补扣一次；
                // 因确认超时才转暂存的消息已扣过（charged=true），不能重复扣。
                if (!msg.charged && pCost > 0 && !pAdmin) {
                    deduct(msg.from, pCost, 'trust.cmd:' + pType);
                    msg.charged = true;
                }
            }
        }

        // 设备重连恢复：若该设备参与的活动会话有宽限定时器，取消它，会话无缝继续
        for (const [sid, session] of sessions) {
            if (session.status === 'terminated') continue;
            if ((session.controller === deviceId || session.host === deviceId) && pendingDisconnects.has(sid)) {
                clearTimeout(pendingDisconnects.get(sid));
                pendingDisconnects.delete(sid);
                logInfo(`设备 ${deviceId.slice(-8)} 重连，恢复会话 ${sid}`);
            }
        }

        ws.on('pong', () => {
            ws.isAlive = true;
        });

        ws.on('message', async (raw) => {
            const isBuf = Buffer.isBuffer(raw);

            // 容错：客户端（OkHttp）可能把 JSON 信令以二进制帧(opcode=0x2)发出，
            // 此时 raw 是 Buffer 但内容其实是 UTF-8 的 JSON 文本（以 '{' 开头）。
            // 视频流是真正的二进制 NALU（首字节为 type=0x01），不会以 '{' 开头，
            // 因此用"首字节是否为 '{' 且能 JSON.parse"来把信令从二进制帧中识别出来。
            const buf = isBuf ? raw : Buffer.from(raw);
            const looksLikeJson = buf.length > 0 && buf[0] === 0x7b; // '{'
            if (looksLikeJson) {
                let m;
                try { m = JSON.parse(buf.toString('utf8')); } catch (e) {
                    return ws.send(JSON.stringify({ op: 'error', payload: { msg: 'invalid_json' } }));
                }
                // 【日志去噪】高频信令(heartbeat/rtc.quality/cmd_ack 等)节流 1s 打一次，
                // 其余关键 op 每次都打（code.connect/trust 绑定等）。
                const op = (m && m.op) || '';
                const noisy = NOISY_OP_RE.test(op);
                if (noisy) {
                    logThrottled('op_' + deviceId + '_' + op, 1000, () =>
                        logInfo(`[CS信令-高频节流] device=${deviceId.slice(-8)} op=${op} sid=${(m && m.sid) || ''} —— 同类消息已节流，实际每 1s 至多一条`));
                } else {
                    logInfo(`[CS信令] device=${deviceId.slice(-8)} op=${op} sid=${(m && m.sid) || ''}`);
                }
                try {
                    await handleMessage(ws, m);
                } catch (e) {
                    logError(`[处理消息异常] device=${deviceId.slice(-8)} op=${op} err=${e && e.message} stack=${e && e.stack && e.stack.split('\n')[0] || ''}`);
                    ws.send(JSON.stringify({ op: 'error', payload: { msg: 'internal', detail: String(e && e.message) } }));
                }
                return;
            }


            // 其余文本（理论上不会到这，纯文本信令也已在上面 JSON 分支处理）
            let m;
            try { m = JSON.parse(raw.toString()); } catch (e) {
                return ws.send(JSON.stringify({ op: 'error', payload: { msg: 'invalid_json' } }));
            }
            const op = (m && m.op) || '';
            const noisy = NOISY_OP_RE.test(op);
            if (noisy) {
                logThrottled('op_' + deviceId + '_' + op, 1000, () =>
                    logInfo(`[WS信令-高频节流] device=${deviceId.slice(-8)} op=${op} sid=${(m && m.sid) || ''}`));
            } else {
                logInfo(`[WS信令] device=${deviceId.slice(-8)} op=${op} sid=${(m && m.sid) || ''}`);
            }
            try {
                await handleMessage(ws, m);
            } catch (e) {
                logError(`[处理消息异常] device=${deviceId.slice(-8)} op=${op} err=${e && e.message}`);
                ws.send(JSON.stringify({ op: 'error', payload: { msg: 'internal', detail: String(e && e.message) } }));
            }
        });

        ws.on('close', () => {
            // 多连接集合：只移除自身这条 ws，保留同一设备的其它连接（如常驻信令），
            // 避免远控页关闭时把"仍在后台保活"的常驻信令连接误判为离线。
            const set = online.get(deviceId);
            if (set) {
                set.delete(ws);
                if (set.size === 0) online.delete(deviceId);
            }
            // 待命设备在"该连接"为待命连接且已无其他连接时才清除（待命前提是保持连接在线）
            // 注：standbyMap.ws 指向的是发起待命的那条连接；若常驻信令连接仍存在则保留待命态。
            if (standbyMap.has(deviceId) && standbyMap.get(deviceId).ws === ws && (!online.has(deviceId))) {
                standbyMap.delete(deviceId);
            }
            logInfo(`连接关闭 device=${deviceId.slice(-8)} 该设备剩余连接=${online.has(deviceId) ? online.get(deviceId).size : 0} 总在线=${online.size}`);
            // 设备已通过其它连接（如常驻信令）保持在线：无需通知离线
            if (online.has(deviceId)) return;
            // 语音通话：设备真正离线，结束其参与的通话并通知对端
            callSignaling.onDeviceOffline(deviceId);
            // 通知信任对端：该设备已离线，控制端列表实时置灰
            notifyTrustPeers(deviceId);
            // 若该设备参与了活动 session，启动宽限定时器（而非立即终止）
            for (const [sid, session] of sessions) {
                if (session.status === 'terminated') continue;
                if (session.controller === deviceId || session.host === deviceId) {
                    if (pendingDisconnects.has(sid)) continue; // 已有宽限定时器
                    logInfo(`设备 ${deviceId.slice(-8)} 断线，会话 ${sid} 进入 ${RECONNECT_GRACE_MS / 1000}s 宽限期`);
                    const timer = setTimeout(() => {
                        pendingDisconnects.delete(sid);
                        const s = sessions.get(sid);
                        if (!s || s.status === 'terminated') return;
                        const peer = peerOf(s, deviceId);
                        logInfo(`设备 ${deviceId.slice(-8)} 宽限期超时未重连，终止会话 ${sid}`);
                        forceTerminate(sid, 'peer_offline').then(() => {
                            relayTo(peer, { op: 'terminate', sid, payload: { reason: 'peer_offline' } });
                        });
                    }, RECONNECT_GRACE_MS);
                    pendingDisconnects.set(sid, timer);
                }
            }
        });

        ws.on('error', (e) => { logError('ws error', deviceId && deviceId.slice(-8), e.message); });
    });

    // 心跳检测。
    // 10s 一轮（原 30s）：设备掉线（尤其通话中直接断网、无 TCP FIN）能被更快判定，
    // 对端更早收到 peer_disconnected，而不是干等半分钟以上。
    // ping 帧仅数十字节，10s 一次对带宽/CPU 影响可忽略。
    const heartbeat = setInterval(() => {
        wss.clients.forEach((ws) => {
            if (ws.isAlive === false) {
                try { ws.terminate(); } catch (e) {}
                return;
            }
            ws.isAlive = false;
            try {

                ws.ping();
            } catch (e) {}
        });
    }, 10 * 1000);

    wss.on('close', () => clearInterval(heartbeat));
    return wss;
}

// ---- 语音通话信令状态机 ----
// 独立模块承载 call.* 的生命周期与计费，依赖由本模块注入，避免把状态散进 2000 行的 switch。
// 放在此处初始化：此时 online / pointsCache / 各函数均已就绪，attach() 由外部在模块加载完成后调用。
const callSignaling = createCallSignaling({
    relayTo,
    relayWithDelivery,
    isTrusted,
    getPoints,
    deduct,
    // 管理设备身份由 admins.json 权威判定，绝不信客户端自称 admin
    isAdmin,
    isOnline: (id) => online.has(id) && online.get(id).size > 0,
    mtxBaseFor: getMediamtxBaseForDevice,
    logInfo,
    logWarn,
    // 录音归档：接听时发上传令牌，结束时触发终稿转写（均在录音模块内部处理失败）
    onCallActive: (info) => callRecording.onCallActive(info),
    onCallEnded: (info) => callRecording.onCallEnded(info),
});

// ---- 消息路由 ----
async function handleMessage(ws, m) {
    const deviceId = ws.deviceId;
    const sid = m.sid;

    // 语音通话信令走独立状态机（含扣费、超时强断、上线补投），不污染会话类 switch。
    if (typeof m.op === 'string' && m.op.startsWith('call.')) {
        return callSignaling.handle(ws, m);
    }

    switch (m.op) {
        case 'code.connect': {
            const code = (m.payload && m.payload.code || '').trim();
            // 传输模式由控制端决定（'webrtc' | 'cs'）。被控端无条件跟随，自己本机开关不参与决策。
            const mode = (m.payload && m.payload.mode === 'webrtc') ? 'webrtc' : 'cs';
            // 内容源由控制端决定（'screen' | 'camera'）。相机实况走 Camera2，无需录屏授权、可后台静默。
            const content = (m.payload && m.payload.content === 'camera') ? 'camera' : 'screen';
            if (!code) { ws.send(JSON.stringify({ op: 'code.reject', payload: { reason: 'empty' } })); break; }
            const r = await consumeControlCode(code);
            if (!r.ok) {
                ws.send(JSON.stringify({ op: 'code.reject', payload: { reason: r.reason } }));
                break;
            }
            const hostId = r.rec.hostId;
            if (hostId === deviceId) {
                ws.send(JSON.stringify({ op: 'code.reject', payload: { reason: 'self' } }));
                break;
            }
            // 被控端必须在线且处于待命（授权录屏后常驻等待），否则无法连接
            if (!online.has(hostId) || online.get(hostId).size === 0 || !(standbyMap.get(hostId) && standbyMap.get(hostId).standby)) {
                ws.send(JSON.stringify({ op: 'code.reject', payload: { reason: 'host_offline' } }));
                break;
            }
            // 信任设备：免确认，直接匹配
            if (isTrusted(deviceId, hostId)) {
                establishSession(deviceId, hostId, code, 'trust', mode, content, m.payload && m.payload.admin, m.payload && m.payload.rmode);
                break;
            }
            // 临时远控（陌生人凭码直连）已移除：仅信任设备可连接
            ws.send(JSON.stringify({ op: 'code.reject', payload: { reason: 'not_trusted' } }));
            break;
        }

        // 被控端授权录屏后进入"待命"：保持在线并等待控制端连接（无需每次进页面点开始）
        case 'standby': {
            const on = !!(m.payload && m.payload.on);
            if (on) {
                standbyMap.set(deviceId, { standby: true, ws, code: genFixedCode(deviceId), since: nowMs() });
                const rec = await createControlCode(deviceId);
                relayTo(deviceId, { op: 'standby.ok', payload: { code: rec.code } });
                logInfo(`设备进入待命 device=${deviceId.slice(-8)} code=${rec.code}`);
            } else {
                standbyMap.delete(deviceId);
                logInfo(`设备退出待命 device=${deviceId.slice(-8)}`);
            }
            // 待命状态变化时主动推给信任我的对端，使其列表实时显示在线/离线
            notifyTrustPeers(deviceId);
            break;
        }

        // 信任绑定：控制端输入对方控制码发起绑定请求，对方弹窗确认
        case 'trust.bind': {
            const code = (m.payload && m.payload.code || '').trim();
            // 未携带名称时用统一档案里的名字（旧客户端不传 name 也能显示正确名字）
            const peerName = (m.payload && m.payload.name) || deviceRegistry.getName(deviceId) || '';
            // 绑定只需解析出对方 deviceId，不占用控制码（否则该码会被置为 connected）
            const r = await lookupControlCode(code);
            if (!r.ok) {
                ws.send(JSON.stringify({ op: 'trust.bind.fail', payload: { reason: r.reason } }));
                break;
            }
            const peerId = r.rec.hostId;
            if (peerId === deviceId) {
                ws.send(JSON.stringify({ op: 'trust.bind.fail', payload: { reason: 'self' } }));
                break;
            }
            if (!online.has(peerId) || online.get(peerId).size === 0 || !(standbyMap.get(peerId) && standbyMap.get(peerId).standby)) {
                ws.send(JSON.stringify({ op: 'trust.bind.fail', payload: { reason: 'peer_offline' } }));
                break;
            }
            pendingTrust.set(code + ':' + deviceId, { from: deviceId, fromName: peerName, to: peerId, code, admin: m.payload && m.payload.admin });
            relayTo(peerId, {
                op: 'trust.incoming', payload: {
                    from: deviceId,
                    fromName: peerName,
                    code,
                }
            });
            ws.send(JSON.stringify({ op: 'trust.bind.waiting', payload: { code } }));
            logInfo(`信任绑定请求 from=${deviceId.slice(-8)} -> to=${peerId.slice(-8)} code=${code}`);
            break;
        }

        // 控制端：拉取当前所有在线设备（排除自己），用于"添加信任设备"弹窗内快速选择。
        // 设备名取连接时上报的系统设备名称；控制码由 deviceId 稳定派生（与客户端本地计算一致）。
        case 'device.list': {
            const list = [];
            for (const otherId of online.keys()) {
                if (otherId === deviceId) continue; // 排除请求方自身
                list.push({
                    deviceId: otherId,
                    name: deviceRegistry.getDisplayName(otherId),
                    code: genFixedCode(otherId),
                    standby: !!(standbyMap.get(otherId) && standbyMap.get(otherId).standby),
                });
            }
            ws.send(JSON.stringify({ op: 'device.list', payload: { list } }));
            logInfo(`>>> device.list 来自 device=${deviceId.slice(-8)} 返回在线设备数=${list.length}`);
            break;
        }

        case 'trust.confirm': {
            const code = (m.payload && m.payload.code || '').trim();
            const from = m.payload && m.payload.from;
            const key = code + ':' + from;
            const pend = pendingTrust.get(key);
            if (!pend || pend.to !== deviceId) {
                ws.send(JSON.stringify({ op: 'error', payload: { msg: 'no_pending' } }));
                break;
            }
            pendingTrust.delete(key);
            addTrust(pend.from, pend.to, pend.fromName, (m.payload && m.payload.name) || '');
            relayTo(pend.from, { op: 'trust.confirmed', payload: { peer: pend.to, name: (m.payload && m.payload.name) || pend.to } });
            ws.send(JSON.stringify({ op: 'trust.confirmed', payload: { peer: pend.from, name: pend.fromName || pend.from } }));
            logInfo(`信任绑定确认 from=${pend.from && pend.from.slice(-8)} <-> to=${pend.to && pend.to.slice(-8)}`);
            // 绑定成功后主动把最新信任列表推给双方，确保控制端实时看到对方"在线·可连接"，
            // 而不依赖控制端收到 trust.confirmed 后再主动拉取（主动拉取可能因连接抖动丢失回包）。
            notifyTrustPeers(pend.from);
            notifyTrustPeers(pend.to);
            break;
        }

        case 'trust.reject': {
            const code = (m.payload && m.payload.code || '').trim();
            const from = m.payload && m.payload.from;
            const key = code + ':' + from;
            const pend = pendingTrust.get(key);
            if (!pend || pend.to !== deviceId) break;
            pendingTrust.delete(key);
            relayTo(pend.from, { op: 'trust.bind.fail', payload: { reason: 'rejected' } });
            break;
        }

        // 查询我的信任设备列表（含在线/待命状态）
        case 'trust.list': {
            const list = getTrustList(deviceId);
            ws.send(JSON.stringify({ op: 'trust.list', payload: { list } }));
            break;
        }

        // 设备名称在线更新：改名后客户端经 WS 推送最新名，写入统一设备档案（持久化），
        // 再向「信任了本设备」的在线对端广播最新信任列表，使对端无需重连即可看到新名。
        case 'device.name': {
            const dname = (m.payload && m.payload.dname || '').toString().trim();
            if (!dname) break;
            // 唯一权威写入：统一设备档案（同时被 HTTP 改名使用），持久化、跨体系一致。
            // 不再写 trustCache —— 信任边只存关系，名称统一在 getTrustList() 解析，
            // 从结构上杜绝"把我的名字写到别人条目上"这类串号问题。
            await deviceRegistry.setName(deviceId, dname);
            // 把最新列表推给信任了本设备的在线对端，使其立即看到新名
            notifyTrustPeers(deviceId);
            logInfo(`设备名称在线更新 device=${deviceId.slice(-8)} dname=${dname}`);
            break;
        }

        // 信任设备一键连接：免确认直接匹配（前提对方在线且待命）
        case 'trust.request': {
            const peerId = (m.payload && m.payload.peer) || '';
            // 传输模式由控制端决定（'webrtc' | 'cs'），被控端无条件跟随
            const mode = (m.payload && m.payload.mode === 'webrtc') ? 'webrtc' : 'cs';
            // 内容源由控制端决定（'screen' | 'camera'）。相机实况走 Camera2，可后台静默。
            const content = (m.payload && m.payload.content === 'camera') ? 'camera' : 'screen';
            logInfo(`[DIAG] trust.request peer=${peerId} rcvContent=${(m.payload && m.payload.content)} => ${content}`);
            const code = genFixedCode(peerId);
            if (!isTrusted(deviceId, peerId)) {
                ws.send(JSON.stringify({ op: 'code.reject', payload: { reason: 'not_trusted' } }));
                break;
            }
            if (!online.has(peerId) || online.get(peerId).size === 0 || !(standbyMap.get(peerId) && standbyMap.get(peerId).standby)) {
                ws.send(JSON.stringify({ op: 'code.reject', payload: { reason: 'host_offline' } }));
                break;
            }
            const r = await consumeControlCode(code);
            if (!r.ok) {
                ws.send(JSON.stringify({ op: 'code.reject', payload: { reason: r.reason } }));
                break;
            }
            establishSession(deviceId, peerId, code, 'trust', mode, content, m.payload && m.payload.admin, m.payload && m.payload.rmode);
            break;
        }

        case 'trust.remove': {
            const peerId = (m.payload && m.payload.peer) || '';
            if (trustCache[deviceId] && trustCache[deviceId][peerId]) {
                delete trustCache[deviceId][peerId];
                saveTrustCache();
            }
            ws.send(JSON.stringify({ op: 'trust.removed', payload: { peer: peerId } }));
            // 删除成功后主动把最新信任列表推回本端，确保 UI 实时刷新（不依赖客户端主动拉取，
            // 规避"未连接时拉取请求被丢弃/连接抖动导致删除界面无反应"的情况）。
            relayTo(deviceId, { op: 'trust.list', payload: { list: getTrustList(deviceId) } });
            // 同时同步通知对端（被删方）清理该信任关系，保持双向一致
            if (trustCache[peerId] && trustCache[peerId][deviceId]) {
                delete trustCache[peerId][deviceId];
                saveTrustCache();
                relayTo(peerId, { op: 'trust.removed', payload: { peer: deviceId } });
                relayTo(peerId, { op: 'trust.list', payload: { list: getTrustList(peerId) } });
            }
            logInfo(`移除信任 device=${deviceId.slice(-8)} peer=${peerId.slice(-8)}`);
            break;
        }

        case 'rtc.offer':
        case 'rtc.answer':
        case 'rtc.ice':
        case 'rtc.meta':
        case 'rtc.quality':
        case 'rtc.encres':
        // 控制端「声音」开关 -> 被控端据此启停音频采集编码（声音同步）
        case 'rtc.audio':
        // 控制端上报解码能力上限 -> 被控端据此钳制编码分辨率（原画质自适应）
        case 'rtc.deccap':
        // 控制端切换编码方式（H264/H265/VP9 等）-> 被控端热更新 MediaMTX 推流编码参数
        case 'rtc.mtxcfg':
        // 相机实况：控制端切换前后置摄像头 -> 被控端切源
        case 'live.camera': {
            const session = sessions.get(sid);
            if (!session || session.status === 'terminated') {
                ws.send(JSON.stringify({ op: 'error', sid, payload: { msg: 'no_session' } }));
                break;
            }
            const peer = peerOf(session, deviceId);
            session.lastActivity = nowMs();
            relayTo(peer, { op: m.op, sid, payload: m.payload });
            break;
        }

        case 'rtc.connected': {
            const session = sessions.get(sid);
            if (!session || session.status === 'terminated') {
                ws.send(JSON.stringify({ op: 'error', sid, payload: { msg: 'no_session' } }));
                break;
            }
            session.lastActivity = nowMs();
            // 必须转发给对端：控制端依赖该信号判定「被控端推流就绪」后才启动 WHEP 拉流，
            // 否则会对尚不存在的流反复 404 盲轮询（首帧 6-15s 黑屏的主因）。
            // 注：此前本 op 被上面 rtc.* 通用 case 组抢先 break，造成本分支实为死代码，
            // session.status 从未被置为 streaming；现已移出该组，本分支正式生效。
            const rtcPeer = peerOf(session, deviceId);
            relayTo(rtcPeer, { op: m.op, sid, payload: m.payload });
            // 仅被控端（推流方）上报的推流就绪才算数，防止控制端伪造信号提前触发扣费/置状态
            if (deviceId === session.host) {
                if (session.status !== 'streaming') {
                    session.status = 'streaming';
                    await persistSession(session, 'streaming');
                }
                // 连接费：会话真正就绪（被控端推流成功）才扣，幂等
                billConnectIfReady(session);
            }
            break;
        }


        case 'cmd': {
            const session = sessions.get(sid);
            if (!session || session.status === 'terminated') {
                ws.send(JSON.stringify({ op: 'error', sid, payload: { msg: 'no_session' } }));
                break;
            }
            // 控制端可下发操作指令；被控端仅会回发 PONG（端到端延时应答），同样走 cmd 通道。
            // 被控端发来的 cmd 一律转发给控制端，不再以 not_controller 拒绝（否则 PONG 被拒导致刷屏报错）。
            if (session.controller !== deviceId) {
                relayTo(session.controller, { op: 'cmd', sid, payload: m.payload });
                break;
            }
            session.lastActivity = nowMs();
            // 脱敏审计：仅记录动作类型与坐标摘要
            const action = m.payload && m.payload.action;
            let detail = null;
            if (action) {
                detail = `${action.type || '?'}` +
                    (action.startX != null ? `@(${Math.round(action.startX)},${Math.round(action.startY)})` : '');
            }
            await audit(sid, deviceId, 'cmd', detail);
            // 转发给被控端
            relayTo(session.host, { op: 'cmd', sid, payload: m.payload });
            break;
        }

        case 'cmd_ack': {
            const session = sessions.get(sid);
            if (!session) break;
            session.lastActivity = nowMs();
            relayTo(session.controller, { op: 'cmd_ack', sid, payload: m.payload });
            break;
        }

        // 信任设备间指令：控制端向"在线"的受控端（未必处于活动会话中）下发指令（如锁屏）。
        // 受控端处理完后通过 trust.cmd_ack 回执，服务器再转发回控制端。
        // 约定：peer 一律放在 payload 内，便于客户端统一用 payload.peer 读取。
        // 应用层投递确认：客户端收到带 did 的下发帧后回这一帧（见 relayWithDelivery）
        case 'trust.cmd_delivered': {
            const did = (m.payload && m.payload.did) || '';
            const rec = pendingDelivery.get(did);
            if (rec && !rec.done) {
                rec.done = true;
                if (rec.timer) clearTimeout(rec.timer);
                for (const d of rec.dids) pendingDelivery.delete(d);
            }
            break;
        }

        // 上线已读对账：控制端把自己「仍未打勾」的发出消息 id 交给对端核实，
        // 对端对确实已展示的逐条回带 msgId 的 ack，弥补任何时期丢失的回执。
        // 纯转发、不计费；对端不在线就静默丢弃，控制端下次上线/进会话会再问一次。
        case 'chat.read_sync': {
            const p = m.payload || {};
            if (p.peer && online.has(p.peer)) {
                relayTo(p.peer, { op: 'chat.read_sync', payload: { ...p, peer: deviceId } });
            }
            break;
        }

        case 'trust.cmd': {
            const payload = m.payload || {};
            const peerId = payload.peer;
            console.log(`[trust.cmd] === 入口: from=${deviceId} payload.peer=${peerId} hasAction=${!!payload.action} peerOnline=${!!(online.get(peerId) && online.get(peerId).size > 0)} controllerIdKnown=${!!payload.action}`);
            // 解析指令类型（离线暂存 & 计费共用）
            let cmdCost = DEFAULT_TRUST_CMD_COST;
            let cmdAdmin = false;
            let cmdType = '';
            try {
                const actObj = JSON.parse(payload.action || '{}');
                const t = actObj && actObj.type;
                if (t && TRUST_CMD_PRICE[t] != null) cmdCost = TRUST_CMD_PRICE[t];
                cmdAdmin = !!(actObj && actObj.admin);
                cmdType = t || '';
                // app.restrict 动态计费：cost = durationMin（每个 APP 的限制时长即消耗积分）
                // 管理设备豁免（cmdAdmin=true 时 trust.cmd 分支不扣费）
                if (cmdType === 'app.restrict' && actObj && actObj.text) {
                    try {
                        const restrictInfo = JSON.parse(actObj.text);
                        cmdCost = restrictInfo.durationMin || 0;
                    } catch (e2) { cmdCost = 0; }
                }
            } catch (e) { cmdCost = DEFAULT_TRUST_CMD_COST; }
            const peerSet = online.get(peerId);
            if (!peerSet || peerSet.size === 0) {
                // 互动类消息（interact.*）对方离线时暂存，等对方上线后批量推送
                if (cmdType.startsWith('interact.')) {
                    if (!pendingInteractMsgs.has(peerId)) pendingInteractMsgs.set(peerId, []);
                    pendingInteractMsgs.get(peerId).push({ from: deviceId, action: payload.action, ts: Date.now() });
                    console.log(`[trust.cmd] 对方离线，暂存互动消息 type=${cmdType} pending=${pendingInteractMsgs.get(peerId).length}`);
                    relayTo(deviceId, { op: 'trust.cmd_ack', payload: { peer: peerId, ok: true, type: cmdType, reason: 'offline_stored' } });
                } else {
                    console.log(`[trust.cmd] 被控端 ${peerId} 不在线，回执失败`);
                    relayTo(deviceId, { op: 'trust.cmd_ack', payload: { peer: peerId, ok: false, type: cmdType, reason: '对方不在线' } });
                }
                break;
            }
            if (!isTrusted(deviceId, peerId)) {
                console.log(`[trust.cmd] ${deviceId} 不信任 ${peerId}，回执失败`);
                relayTo(deviceId, { op: 'trust.cmd_ack', payload: { peer: peerId, ok: false, type: cmdType, reason: '非信任设备' } });
                break;
            }
            // 透传给受控端（relayTo 按 deviceId 遍历其所有在线连接发送），
            // 携来源 deviceId（控制端，写入 payload.peer）以便其回执；action 为编码后的 ActionJson 字符串
            console.log(`[trust.cmd] 转发 -> 被控端 ${peerId} action=${(payload.action || '').slice(0, 80)}`);
            // 转发后等对方应用层确认；没等到（半开连接 / 瞬间断网）就按离线暂存，
            // 并给发送方补一条 offline_stored，避免「消息既没送到、也没有离线提示」的静默丢失。
            relayWithDelivery(
                peerId,
                { op: 'trust.cmd', payload: { peer: deviceId, action: payload.action } },
                () => {
                    if (!cmdType.startsWith('interact.')) return;
                    if (!pendingInteractMsgs.has(peerId)) pendingInteractMsgs.set(peerId, []);
                    const q = pendingInteractMsgs.get(peerId);
                    // 按 action 去重：若对端其实收到了、只是确认帧丢了，上线补投时不会重复入队
                    if (!q.some(x => x.action === payload.action)) {
                        // charged=true：这条在 forward 分支已扣过费，补投时不能再扣
                        q.push({ from: deviceId, action: payload.action, ts: Date.now(), charged: true });
                    }
                    console.log(`[delivery] 互动消息转入离线暂存 -> ${peerId} type=${cmdType} pending=${q.length}`);
                    relayTo(deviceId, { op: 'trust.cmd_ack', payload: { peer: peerId, ok: true, type: cmdType, reason: 'offline_stored' } });
                }
            );
            // 转发即送达：立即扣费（回执分支不再扣，避免重复计费）

            if (cmdCost > 0 && !cmdAdmin) {
                deduct(deviceId, cmdCost, 'trust.cmd:' + cmdType);
            }
            break;
        }

        // 受控端处理 trust.cmd 后的回执：payload.peer 为下发时服务器填入的控制端 deviceId
        case 'trust.cmd_ack': {
            const payload = m.payload || {};
            const controllerId = payload.peer;
            console.log(`[trust.cmd_ack] === 入口: from=${deviceId} controllerId=${controllerId} ok=${payload.ok} reason=${payload.reason || ''} url=${(payload.url || '').slice(0, 80)} isReal=${payload.isReal}`);
            // ── APP 使用限制 bypass：被控端消耗积分提前结束限制 ──
            // 从被控端（deviceId = 消息来源方）扣除 ceil(cost) 积分，回执 app.restrict.bypass.result
            // 管理设备豁免（不扣费，直接回执成功）
            if (payload.type === 'app.restrict.bypass' && payload.ok) {
                try {
                    const bypassInfo = JSON.parse(payload.extra || '{}');
                    const cost = Math.ceil(bypassInfo.cost || 0);
                    // 检查被控端是否为管理设备（管理设备 bypass 免积分）
                    // 注意：管理设备标记来自 admins.json（isAdmin()），不在 points 对象里，
                    // 故不能用 myPoints.isAdmin（恒为 undefined），否则管理设备也会被扣费、通知也会发全。
                    const myPoints = getPoints(deviceId);
                    const isAdminDevice = isAdmin(deviceId);
                    if (isAdminDevice || cost <= 0) {
                        // 管理设备或 cost=0：直接回执成功，不扣费
                        console.log(`[bypass] 管理设备/免积分 deviceId=${deviceId.slice(-8)} cost=${cost}`);
                        relayTo(deviceId, { op: 'trust.cmd_ack', payload: { peer: deviceId, ok: true, type: 'app.restrict.bypass.result' } });
                    } else if (myPoints.balance < cost) {
                        // 余额不足
                        console.log(`[bypass] 余额不足 deviceId=${deviceId.slice(-8)} balance=${myPoints.balance} cost=${cost}`);
                        relayTo(deviceId, { op: 'trust.cmd_ack', payload: { peer: deviceId, ok: false, type: 'app.restrict.bypass.result', reason: '积分不足，当前余额 ' + myPoints.balance } });
                    } else {
                        // 扣费并回执成功
                        deduct(deviceId, cost, 'app.restrict.bypass:' + (bypassInfo.pkg || ''));
                        console.log(`[bypass] 扣费成功 deviceId=${deviceId.slice(-8)} cost=${cost} pkg=${bypassInfo.pkg || ''}`);
                        relayTo(deviceId, { op: 'trust.cmd_ack', payload: { peer: deviceId, ok: true, type: 'app.restrict.bypass.result' } });
                        // 仅被控端非管理设备且扣费成功时，通知控制端（管理设备 bypass 不通知）
                        if (controllerId && controllerId !== deviceId) {
                            const notifyMsg = bypassInfo.pkg ? `对方已消耗 ${cost} 积分提前结束使用限制` : '对方已提前结束使用限制';
                            relayTo(controllerId, { op: 'trust.cmd_ack', payload: { peer: deviceId, ok: true, type: 'app.restrict.bypass.notify', reason: notifyMsg } });
                        }
                    }
                } catch (e) {
                    console.error('[bypass] 解析失败', e);
                    relayTo(deviceId, { op: 'trust.cmd_ack', payload: { peer: deviceId, ok: false, type: 'app.restrict.bypass.result', reason: '服务器处理失败' } });
                }
                break; // 不走通用 trust.cmd_ack 转发逻辑
            }
            // 计费已在「转发送达」时完成（见 trust.cmd 分支），此处不再扣费，
            // 仅清理待扣费登记，避免内存泄漏。
            const costKey = controllerId + ':' + deviceId;
            pendingTrustCost.delete(costKey);
            const targetSet = online.get(controllerId);
            if (targetSet && targetSet.size > 0) {
                // 透传完整 payload（含 ok/reason/url 等快照字段），仅覆盖 peer 为回执来源设备（被控端）
                console.log(`[trust.cmd_ack] 转发 -> 控制端 ${controllerId}`);
                const forwarded = { ...payload, peer: deviceId };
                // 同样要等控制端应用层确认：否则「服务端以为在线」的僵尸连接会吞掉回执，
                // 发送方那条消息就永远停在空心圆圈（本轮修复的核心现象）。
                relayWithDelivery(
                    controllerId,
                    { op: 'trust.cmd_ack', payload: forwarded },
                    () => {
                        if (!controllerId) return;
                        if (!pendingTrustAcks.has(controllerId)) pendingTrustAcks.set(controllerId, []);
                        const q = pendingTrustAcks.get(controllerId);
                        if (q.length < PENDING_ACK_MAX) {
                            q.push({ payload: forwarded, ts: Date.now() });
                            console.log(`[delivery] 回执未确认，转入离线暂存 -> ${controllerId} type=${payload.type || ''}`);
                        }
                    }
                );
            } else if (controllerId) {
                // 控制端（原消息发送方）此刻离线/锁屏断链：暂存回执，等它上线后补投。
                // peer 在这里就固定为回执发起方 deviceId，与在线转发时的 payload 完全一致。
                const forwarded = { ...payload, peer: deviceId };
                if (!pendingTrustAcks.has(controllerId)) pendingTrustAcks.set(controllerId, []);
                const q = pendingTrustAcks.get(controllerId);
                if (q.length < PENDING_ACK_MAX) {
                    q.push({ payload: forwarded, ts: Date.now() });
                    console.log(`[trust.cmd_ack] 控制端 ${controllerId} 不在线，暂存回执(${q.length})待补投 type=${payload.type || ''}`);
                } else {
                    console.log(`[trust.cmd_ack] 控制端 ${controllerId} 待补投回执已达上限，丢弃 type=${payload.type || ''}`);
                }
            }
            break;
        }

        // ══════════════ 远程「实时通知」══════════════
        // 控制端进入「实时通知」页 → notify.start（被控端回 notify.snapshot 全量快照）；
        // 其后被控端每收到一条新通知即以 notify.post 实时推送；
        // 控制端停留页面期间每 8s 发 notify.ping 心跳（被控端据此判断控制端是否还在）；
        // 控制端退出页面发 notify.stop 立即停止。
        // 安全：与 trust.cmd 一致，校验在线 + 信任关系；不计费、不依赖会话(sid)。
        case 'notify.start':
        case 'notify.stop':
        case 'notify.ping': {
            const payload = m.payload || {};
            const peerId = payload.peer;
            if (!peerId) break;
            const peerSet = online.get(peerId);
            // 心跳/停止属于尽力而为，失败无需回执；仅 start 需要回执以免控制端一直转圈
            const needAck = (m.op === 'notify.start');
            if (!peerSet || peerSet.size === 0) {
                if (needAck) relayTo(deviceId, { op: 'notify.snapshot', payload: { peer: peerId, ok: false, reason: '对方不在线' } });
                break;
            }
            if (!isTrusted(deviceId, peerId)) {
                if (needAck) relayTo(deviceId, { op: 'notify.snapshot', payload: { peer: peerId, ok: false, reason: '非信任设备' } });
                break;
            }
            relayTo(peerId, { op: m.op, payload: { peer: deviceId } });
            break;
        }

        // 被控端 → 控制端：通知栏快照 / 单条新通知实时推送
        case 'notify.snapshot':
        case 'notify.post': {
            const payload = m.payload || {};
            const controllerId = payload.peer;
            if (!controllerId) break;
            // 校验控制端确实信任本被控端，防止伪造推送
            if (!isTrusted(controllerId, deviceId)) break;
            const targetSet = online.get(controllerId);
            if (targetSet && targetSet.size > 0) {
                relayTo(controllerId, { op: m.op, payload: { ...payload, peer: deviceId } });
            }
            break;
        }

        // 积分：查询余额 / 每日签到
        case 'points.query': {
            // page 可选：客户端「查看更多」时带 page=1 拉取较早的 30 条（合计 50）
            const pq = m.payload || {};
            const page = pq.page ? parseInt(pq.page, 10) : 0;
            pushPoints(deviceId, page);
            break;
        }
        case 'points.signin': {
            const p = getPoints(deviceId);
            if (p.signinDate === todayStr()) {
                // 今日已签：仅回推当前状态（canSignin=false）
                pushPoints(deviceId);
                break;
            }
            // 连续签到：依据上次签到日期判断是否断签，断签则重新从第 1 天计起
            const prev = p.signinStreak || 0;
            const streak = (p.signinDate && p.signinDate === yesterdayStr()) ? prev + 1 : 1;
            const cycleDay = signinCycleDayOf(streak);
            const reward = signinRewardOf(streak);
            p.signinStreak = streak;
            p.signinDate = todayStr();
            p.balance = Math.round((p.balance + reward) * 10) / 10;
            p.totalEarned = (p.totalEarned || 0) + reward;
            savePoints(deviceId);
            logInfo(`[POINTS] 签到 device=${deviceId.slice(-8)} 连续${streak}天 第${cycleDay}天 +${reward} 余额=${p.balance}`);
            addHistory(deviceId, 'signin', reward, p.balance, `连续第${streak}天·第${cycleDay}天`);
            pushPoints(deviceId);
            pushNotice(deviceId, 'signin', reward);
            break;
        }

        // ── 积分商城（气泡皮肤，2026-10-31）──
        // 价格表与客户端 BubbleSkins 严格同名同价（改动必须双端同步）。
        // 购买：校验价格/余额 → 扣费记账 → 追加 ownedSkins → 自动装备 equippedSkin
        //       → pushPoints 刷新本机 → skin.updated 广播信任对端（对端渲染你的气泡用）。
        // 装备：仅限已拥有（default 恒可），切换同样广播对端。全程幂等可重试。
        case 'points.skin.purchase': {
            const skinId = (m.payload && m.payload.skinId) || '';
            const price = SKIN_CATALOG[skinId];
            if (!price) {
                relayTo(deviceId, { op: 'skin.result', payload: { ok: false, skinId, reason: '未知皮肤' } });
                break;
            }
            const p = getPoints(deviceId);
            p.ownedSkins = Array.isArray(p.ownedSkins) ? p.ownedSkins : [];
            if (p.ownedSkins.includes(skinId)) {
                // 已拥有：不重复扣费，直接装备
                p.equippedSkin = skinId;
                savePoints(deviceId);
                pushPoints(deviceId);
                broadcastSkin(deviceId, skinId);
                relayTo(deviceId, { op: 'skin.result', payload: { ok: true, skinId, alreadyOwned: true } });
                break;
            }
            if (p.balance < price) {
                relayTo(deviceId, { op: 'skin.result', payload: { ok: false, skinId, reason: '积分不足' } });
                break;
            }
            p.balance = Math.round((p.balance - price) * 10) / 10;
            p.totalSpent = (p.totalSpent || 0) + price;
            p.ownedSkins.push(skinId);
            p.equippedSkin = skinId;
            savePoints(deviceId);
            logInfo(`[POINTS] 购买皮肤 device=${deviceId.slice(-8)} skin=${skinId} -${price} 余额=${p.balance}`);
            addHistory(deviceId, 'skin_purchase', -price, p.balance, `购买气泡皮肤「${skinId}」`);
            pushPoints(deviceId);
            pushNotice(deviceId, 'skin_purchase', -price);
            broadcastSkin(deviceId, skinId);
            relayTo(deviceId, { op: 'skin.result', payload: { ok: true, skinId } });
            break;
        }
        case 'points.skin.equip': {
            const skinId = (m.payload && m.payload.skinId) || 'default';
            if (skinId !== 'default' && !SKIN_CATALOG[skinId]) {
                relayTo(deviceId, { op: 'skin.result', payload: { ok: false, skinId, reason: '未知皮肤' } });
                break;
            }
            const p = getPoints(deviceId);
            p.ownedSkins = Array.isArray(p.ownedSkins) ? p.ownedSkins : [];
            if (skinId !== 'default' && !p.ownedSkins.includes(skinId)) {
                relayTo(deviceId, { op: 'skin.result', payload: { ok: false, skinId, reason: '尚未拥有该皮肤' } });
                break;
            }
            p.equippedSkin = skinId;
            savePoints(deviceId);
            pushPoints(deviceId);
            broadcastSkin(deviceId, skinId);
            relayTo(deviceId, { op: 'skin.result', payload: { ok: true, skinId } });
            break;
        }

        // 控制端查询自身是否为管理设备（仅查询，admin 标记实际由控制端在指令内携带）
        case 'admin.query': {
            ws.send(JSON.stringify({ op: 'admin.status', payload: { isAdmin: isAdmin(deviceId), allowSelfSwitch: isSelfSwitchAllowed(deviceId) } }));
            break;
        }

        // 管理设备 APP 内自切换：需管理页为该设备开启「允许自切换」，直接修改 admins.json
        // 并走 setAdmin 的 admin.updated 推送链路（与网页后台开关完全同源，被控端无需感知）。
        // 安全边界：仅当本机当前被授予自切换权限才可双向切换；未开启的设备请求会被拒绝。
        case 'admin.self.switch': {
            const sw = m.payload || {};
            if (!isSelfSwitchAllowed(deviceId)) {
                logWarn(`[ADMIN] 自切换被拒绝（未开启允许自切换）device=${deviceId.slice(-8)}`);
                ws.send(JSON.stringify({ op: 'admin.status', payload: { isAdmin: isAdmin(deviceId), allowSelfSwitch: false } }));
                break;
            }
            const want = !!sw.isAdmin;
            if (isAdmin(deviceId) !== want) {
                setAdmin(deviceId, want, 'self_switch');
            } else {
                ws.send(JSON.stringify({ op: 'admin.status', payload: { isAdmin: isAdmin(deviceId), allowSelfSwitch: true } }));
            }
            break;
        }

        case 'terminate': {
            const session = sessions.get(sid);
            if (!session) break;
            await forceTerminate(sid, (m.payload && m.payload.reason) || 'user');
            const peer = peerOf(session, deviceId);
            relayTo(peer, { op: 'terminate', sid, payload: { reason: (m.payload && m.payload.reason) || 'user' } });
            await expireCode(session.code);
            break;
        }


        case 'ping': {
            ws.send(JSON.stringify({ op: 'pong' }));
            // 待命设备：心跳时续期固定控制码，确保长期在线期间码持续有效
            if (standbyMap.has(deviceId) && standbyMap.get(deviceId).standby) {
                createControlCode(deviceId).catch(e => logError('待命心跳续期失败', e));
            }
            break;
        }

        default:
            ws.send(JSON.stringify({ op: 'error', payload: { msg: 'unknown_op', op: m.op } }));
    }
}

// ---- 订阅/套餐查询（供 WebSocket 与 REST 共用） ----
function setSubscription(deviceId, plan) {
    subscriptionCache[deviceId] = plan;
    fs.writeFile(SUBSCRIPTION_FILE, JSON.stringify(subscriptionCache, null, 2), (e) => {
        if (e) logError('订阅缓存刷盘失败', e);
    });
}

// ---- 超时强断定时器（服务端驱动，客户端无法伪造） ----
function startTimeoutWatchdog() {
    setInterval(async () => {
        const t = nowMs();
        for (const [sid, session] of sessions) {
            if (session.status === 'terminated') { sessions.delete(sid); continue; }
            const elapsed = t - session.startedAt;
            if (elapsed > session.limitMs) {
                logInfo(`会话超时强断: ${sid}, plan=${session.plan}, elapsed=${elapsed}ms`);
                await forceTerminate(sid, 'timeout');
            }
        }
    }, 30 * 1000);
}

// ---- ICE 配置下发（含 TURN 中继）----
// 跨网络（4G/对称 NAT）直连失败时，WebRTC 必须走 TURN 中继才能建立媒体通道，否则控制端黑屏。
// TURN 凭证通过环境变量配置（避免硬编码到客户端 / 防被盗刷）：
//   TURN_URL        可多个，用 | 分隔，例如 turn:turn.example.com:3478?transport=udp|turns:turn.example.com:5349
//   TURN_USERNAME   长期凭证用户名
//   TURN_CREDENTIAL 长期凭证密码
//   ENCRYPT_KEY     与 APP 后台「加密秘钥」一致；配合 TURN_PRE_ENCRYPTED=false（默认）时，服务端子
//                   端用此密钥把明文 TURN 凭证加密后下发，APP 端用同一秘钥解密。
//   TURN_PRE_ENCRYPTED=true  表示 .env 里的 TURN_URL/USERNAME/CREDENTIAL「已经是」用同一密钥加密后的值，
//                   服务端不再二次加密，直接原样作为 payload 下发（APP 端解密即用）。
//                   适用于：不想在 .env 明文存放 TURN 凭证的场景（推荐个人部署使用此模式）。
//                   未配置 ENCRYPT_KEY 且非 PRE_ENCRYPTED 时：若配了 TURN 则拒绝明文下发凭证（返回空 TURN），
//                   避免长期凭证以明文暴露在 /api/ice-config 接口。
// 加密算法与 APP 端 ApiListManager.encryptUrl/decryptUrl 一致：XOR + Base64（见 crypto-util.js）。
function getIceConfig() {
    // STUN 为公共服务，无需加密，始终下发（用于 P2P 打洞）
    const stun = [
        { urls: 'stun:stun.l.google.com:19302' },
        { urls: 'stun:stun1.l.google.com:19302' },
    ];
    const turnUrl = process.env.TURN_URL;
    if (!turnUrl || !process.env.TURN_USERNAME || !process.env.TURN_CREDENTIAL) {
        logInfo('[ice] 未配置 TURN 环境变量，仅使用公共 STUN（跨网络可能无法直连）');
        return { encrypted: false, stun, turn: [] };
    }
    const key = process.env.ENCRYPT_KEY;
    const preEncrypted = process.env.TURN_PRE_ENCRYPTED === 'true';
    if (!preEncrypted) {
        // ---- 明文模式：服务端用 ENCRYPT_KEY 加密后再下发 ----
        if (!key) {
            logWarn('[ice] 已配置 TURN 但未配置 ENCRYPT_KEY，拒绝明文下发长期凭证，仅返回 STUN');
            return { encrypted: false, stun, turn: [] };
        }
        const turnList = turnUrl.split('|').filter(Boolean).map(raw => ({
            urls: raw.trim(),
            username: process.env.TURN_USERNAME,
            credential: process.env.TURN_CREDENTIAL,
        }));
        const payload = xorBase64(JSON.stringify({ turn: turnList }), key);
        logInfo(`[ice] 已加密(明文模式) TURN 配置下发，共 ${turnList.length} 个（凭证已加密）`);
        return { encrypted: true, payload, stun };
    }
    // ---- 预加密模式（TURN_PRE_ENCRYPTED=true）----
    // 约定：TURN_URL 直接填「用 ENCRYPT_KEY 加密整个 {turn:[{urls,username,credential}]} JSON 后的密文」，
    // 服务端原样作为 payload 下发，APP 端用同一秘钥解密即得 {turn:[...]}。USERNAME/CREDENTIAL 无需填写。
    // 这样 .env 里不出现明文 TURN 凭证（个人部署推荐）。
    try {
        const payload = turnUrl.trim();
        logInfo('[ice] 预加密模式：TURN_URL 直接作为加密 payload 下发（长度=%d）', payload.length);
        return { encrypted: true, payload, stun };
    } catch (e) {
        logError('[ice] 预加密模式处理失败，仅返回 STUN：', e.message);
        return { encrypted: false, stun, turn: [] };
    }
}

/**
 * 数据迁移「覆盖导入」后热重载磁盘派生缓存。
 * 迁移包会整体替换 data/，进程内这些缓存仍是导入前的旧值；若不重置，
 * 后续任何一次写操作都会把旧内存快照写回磁盘，造成「导入看似成功、数据却被回滚」。
 * 连接态（online/sessions/pending*）保持不动，避免打断正在进行的远程会话；
 * dotenv、TLS 证书、签名密钥等启动时一次性读取的状态仍需重启服务刷新。
 */
function reloadDiskCaches() {
    pointsCache = {};
    adminCache = readJson(ADMIN_FILE, {});
    trustCache = readJson(TRUST_FILE, {});
    subscriptionCache = null;
    console.log('[remote] 数据迁移导入完成，已重载磁盘派生缓存（points/admins/trust/subscription）');
    return true;
}

module.exports = {
    attach,
    registerVerify,
    // 设备名变更后由外部（HTTP 改名接口）调用：把最新信任列表推给在线对端。
    // 解决旧实现"HTTP 改名只落盘、对端要等对方重连才看得到"的问题。
    notifyDeviceNameChanged: (deviceId) => notifyTrustPeers(deviceId),
    // 头像变更后由外部（HTTP 上传接口）调用：直接给"信任了该设备"的在线对端推送 avatar.updated，
    // 携带上传者 deviceId + 新版本号；客户端据此失效旧缓存并重拉（未变更则对端用本地缓存，不重复下载）。
    notifyAvatarChanged: (deviceId, version) => notifyAvatarPeers(deviceId, version),
    // 表情 catalog 变更后由外部（管理页保存）调用：向所有在线设备广播 emoji.catalog.update，
    // 客户端收到后调用 EmojiCatalog.preload() 做 hash 增量同步（仅下载变更文件，非全量）。
    broadcastEmojiCatalogUpdate: () => {
        const msg = JSON.stringify({ op: 'emoji.catalog.update', payload: { ts: Date.now() } });
        for (const [deviceId, set] of online) {
            for (const ws of set) {
                if (ws && ws.readyState === ws.OPEN) {
                    try { ws.send(msg); } catch (e) { /* ignore */ }
                }
            }
        }
    },
    setSubscription,
    getPlan,
    getIceConfig,
    startTimeoutWatchdog,
    isAdmin,
    setAdmin,
    getAllAdmins,
    isSelfSwitchAllowed,
    setSelfSwitchAllowed,
    getPoints,
    adjustPoints,
    // 语音通话运行态（振铃/通话中/待补投未接数），供后台诊断
    getCallStats: () => callSignaling.stats(),
    // 管理页「删除设备」：清空远程协助体系内该设备的全部数据与内存态
    purgeDevice,
    // 数据迁移覆盖导入后由 server.js 调用：重载磁盘派生缓存
    reloadDiskCaches,
    _internal: { online, sessions, consumeControlCode, lookupControlCode, createControlCode },
};
