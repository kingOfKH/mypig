require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bodyParser = require('body-parser');
const multer = require('multer');
const AdmZip = require('adm-zip');
// 头像压缩：纯 JS 实现，零原生编译，跨平台必装得上（已锁定 0.22.x 稳定 API）
const Jimp = require('jimp');
const fs = require('fs');
const path = require('path');
const http = require('http');
const zlib = require('zlib');
const remoteAssist = require('./remote-assist');
// 超级表情静态缩略图渲染（rlottie wasm，与 APP 同引擎，可渲染 lottie-web 渲染为空白的 v5.12.x 文件）
const { renderLottieThumb } = require('./lottieThumb.cjs');
// 统一设备档案：全服务唯一的设备名权威存储（HTTP 体系与 WS 体系共用）
const deviceRegistry = require('./device-registry');
const https = require('https');
// 纯 JS 自签名证书库：无需系统 openssl、无原生编译，首次启动自动生成证书（含长期有效、无域名/IP SAN，
// 因 Android 客户端采用「首次信任学习(TOFU)式公钥锁定」+ 自定义主机名校验，不依赖证书里的主机名/IP）。
const selfsigned = require('selfsigned');
const { execFile } = require('child_process');
const os = require('os');

// 全局兜底：任何未捕获异常/未处理的 Promise rejection 都不应直接杀死进程。
// （历史崩溃：audit.log 的 WriteStream 在 fd 失效时抛出未捕获 'error' 事件导致 EBADF 进程退出）
// 此处记录后不退出，配合 pm2/nodemon 等进程管理器自动重启策略。
process.on('uncaughtException', (e) => {
    console.error('[uncaughtException]', e.code, e.message, '\n', e.stack);
});
process.on('unhandledRejection', (r) => {
    console.error('[unhandledRejection]', r);
});

const app = express();
const PORT = process.env.PORT || 10000;
const HOST = '0.0.0.0';

app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(bodyParser.json({ limit: '50mb' }));
app.use(bodyParser.urlencoded({ extended: true, limit: '50mb' }));

// ===================== 后台页面登录保护 =====================
// 目标：/admin、/publish、/versions 三个后台 HTML 页面以及 /public/* 静态资源必须登录后访问。
// 边界（重要）：APP 使用的 /api/*（除管理接口）、/ws/remote、/snapshots/*、/clipboards/*
// 必须保持开放，否则 Android 客户端无法工作。
// 实现：不引入 session 依赖，使用「签名 Cookie（无状态）」。
//   Cookie 内直接携带 {u:用户名, exp:过期时间戳} 并用 HMAC-SHA256 签名，服务端不保存会话。
//   因此【重启服务后已登录用户无需重新登录】（只要未超过有效期）。
//   签名密钥持久化在 data/.session-secret（首次运行自动生成、重启不变）；也可用环境变量
//   SESSION_SECRET 覆盖。注意：若更换签名密钥，所有已登录 Cookie 会立即失效（需重新登录）。
const crypto = require('crypto');
const PAGE_AUTH_USER = process.env.PAGE_AUTH_USER || 'admin';
const PAGE_AUTH_PASS = process.env.PAGE_AUTH_PASS || '111111';
const PAGE_AUTH_COOKIE = 'sc_sid';
const PAGE_AUTH_TTL_MS = 12 * 60 * 60 * 1000; // 登录有效期 12 小时

// 稳定的签名密钥：优先环境变量 SESSION_SECRET；否则使用 data/.session-secret 文件（首次运行自动生成并持久化）。
const SESSION_SECRET_FILE = path.join(__dirname, 'data', '.session-secret');
function loadSessionSecret() {
  if (process.env.SESSION_SECRET) return String(process.env.SESSION_SECRET);
  try {
    if (fs.existsSync(SESSION_SECRET_FILE)) {
      const s = fs.readFileSync(SESSION_SECRET_FILE, 'utf8').trim();
      if (s) return s;
    }
  } catch (e) { /* 忽略，走下方生成 */ }
  const generated = crypto.randomBytes(32).toString('hex');
  try {
    if (!fs.existsSync(path.dirname(SESSION_SECRET_FILE))) {
      fs.mkdirSync(path.dirname(SESSION_SECRET_FILE), { recursive: true });
    }
    fs.writeFileSync(SESSION_SECRET_FILE, generated, { mode: 0o600 });
  } catch (e) {
    console.error('[session] 无法持久化签名密钥，重启后已登录用户需重新登录：', e.message);
  }
  return generated;
}
const SESSION_SECRET = loadSessionSecret();

function base64urlEncode(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function base64urlDecode(str) {
  str = String(str).replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  return Buffer.from(str, 'base64');
}

// 签发登录 Cookie 值：payload.signature（均为 base64url）
function signSession(payloadObj) {
  const payload = base64urlEncode(Buffer.from(JSON.stringify(payloadObj), 'utf8'));
  const sig = base64urlEncode(crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest());
  return `${payload}.${sig}`;
}
// 校验签名并返回 {u, exp}，失败（篡改/过期/格式错）返回 null
function verifySession(cookieValue) {
  if (!cookieValue || typeof cookieValue !== 'string') return null;
  const dot = cookieValue.lastIndexOf('.');
  if (dot <= 0) return null;
  const payload = cookieValue.slice(0, dot);
  const sig = cookieValue.slice(dot + 1);
  const expected = base64urlEncode(crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest());
  // 定长比较，防时序侧信道
  if (sig.length !== expected.length) return null;
  let diff = 0;
  for (let i = 0; i < sig.length; i++) diff |= sig.charCodeAt(i) ^ expected.charCodeAt(i);
  if (diff !== 0) return null;
  try {
    const obj = JSON.parse(base64urlDecode(payload).toString('utf8'));
    if (!obj || typeof obj.u !== 'string' || typeof obj.exp !== 'number') return null;
    if (Date.now() > obj.exp) return null; // 已过期
    return obj;
  } catch (e) { return null; }
}

function parseCookieHeader(header) {
    const out = {};
    if (!header) return out;
    header.split(';').forEach((part) => {
        const idx = part.indexOf('=');
        if (idx < 0) return;
        const k = part.slice(0, idx).trim();
        const v = part.slice(idx + 1).trim();
        if (k) { try { out[k] = decodeURIComponent(v); } catch (e) { out[k] = v; } }
    });
    return out;
}

// 返回已登录用户名，未登录返回 null
function pageAuthUser(req) {
    const cookie = parseCookieHeader(req.headers.cookie)[PAGE_AUTH_COOKIE];
    const s = verifySession(cookie);
    return s ? s.u : null;
}
function isPageAuthed(req) { return !!pageAuthUser(req); }

/** 页面用：未登录跳转登录页（携带回跳地址） */
function requirePageAuth(req, res, next) {
    if (isPageAuthed(req)) return next();
    const redirect = encodeURIComponent(req.originalUrl || '/admin');
    return res.redirect(`/login?redirect=${redirect}`);
}

/** 接口用：未登录返回 401 JSON（避免页面 fetch 被重定向成 HTML 导致解析失败） */
function requirePageAuthJson(req, res, next) {
    if (isPageAuthed(req)) return next();
    return res.status(401).json({ success: false, error: '未登录或登录已过期' });
}

// 登录页
app.get('/login', (req, res) => {
    if (isPageAuthed(req)) return res.redirect('/admin');
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

// 登录提交
app.post('/api/page-login', (req, res) => {
    const { username, password } = req.body || {};
    if (username !== PAGE_AUTH_USER || String(password) !== String(PAGE_AUTH_PASS)) {
        return res.json({ success: false, message: '用户名或密码错误' });
    }
    const token = signSession({ u: username, exp: Date.now() + PAGE_AUTH_TTL_MS });
    res.setHeader('Set-Cookie',
        `${PAGE_AUTH_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${Math.floor(PAGE_AUTH_TTL_MS / 1000)}`);
    res.json({ success: true });
});

// 退出登录
app.get('/logout', (req, res) => {
    res.setHeader('Set-Cookie', `${PAGE_AUTH_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`);
    return res.redirect('/login');
});

// 健康检查端点（供 App "测试连接" 功能使用）
app.get('/api/health', (req, res) => {
    res.json({ ok: true, ts: Date.now() });
});

const DATA_DIR = path.join(__dirname, 'data');
const DEVICES_DIR = path.join(DATA_DIR, 'devices');
const USAGE_DIR = path.join(DATA_DIR, 'usage');
const SNAPSHOT_DIR = path.join(DATA_DIR, 'snapshots');
const CLIPBOARD_DIR = path.join(DATA_DIR, 'clipboards');
// 已发布 APK 与版本元数据存放目录（APP 自动更新功能）
const UPDATES_DIR = path.join(__dirname, 'updates');
const AVATAR_DIR = path.join(DATA_DIR, 'avatars');
fs.mkdirSync(AVATAR_DIR, { recursive: true });
const LATEST_JSON = path.join(UPDATES_DIR, 'latest.json');

function ensureDirectories() {
    [DATA_DIR, DEVICES_DIR, USAGE_DIR, SNAPSHOT_DIR, CLIPBOARD_DIR, UPDATES_DIR].forEach(dir => {
        if (!fs.existsSync(dir)) {
            fs.mkdirSync(dir, { recursive: true });
        }
    });
}
ensureDirectories();
// 头像 v1 锚点归档（幂等）：把功能上线前已存在的头像补写为 v<1>.jpg，历史消息钉在第一版头像
bootstrapAvatarV1Archive();

function safeReadJSON(filePath, defaultValue = null) {
    try {
        if (!fs.existsSync(filePath)) {
            console.log(`文件不存在: ${filePath}, 返回默认值`);
            return defaultValue;
        }
        const content = fs.readFileSync(filePath, 'utf8');
        if (!content || !content.trim()) {
            console.log(`文件为空: ${filePath}, 返回默认值`);
            return defaultValue;
        }
        const data = JSON.parse(content);
        console.log(`成功读取文件: ${filePath}, 数据: ${JSON.stringify(data).substring(0, 100)}`);
        return data;
    } catch (e) {
        console.error(`读取JSON文件失败 ${filePath}:`, e);
        return defaultValue;
    }
}

function safeWriteJSON(filePath, data) {
    try {
        const dir = path.dirname(filePath);
        if (!fs.existsSync(dir)) {
            fs.mkdirSync(dir, { recursive: true });
            console.log(`创建目录: ${dir}`);
        }
        fs.writeFileSync(filePath, JSON.stringify(data, null, 2));
        console.log(`成功写入文件: ${filePath}, 数据: ${JSON.stringify(data).substring(0, 100)}`);
        return true;
    } catch (e) {
        console.error(`写入JSON文件失败 ${filePath}:`, e);
        return false;
    }
}
/**
 * 解析 APK 安装包内的二进制 AndroidManifest.xml，提取 versionName / versionCode。
 * 纯 Node 实现，不依赖 Android SDK / aapt。
 *
 * APK 是 ZIP：AndroidManifest.xml 为 Android 二进制 XML 格式。
 * - 文件由若干 chunk 组成，chunk 头：type(u16 LE) + headerSize(u16 LE) + size(u32 LE)。
 * - 根元素 RES_XML_START_ELEMENT = 0x0102，其 name 以框架资源 ID 0x01010000 表示 <manifest>。
 * - 元素属性区：每个属性 20 字节 = namespace(4)+nameResId(4)+rawValue(4)+typedValue(8)；
 *   typedValue = size(2)+res0(1)+type(1)+data(4)。
 * - android:versionCode 资源 ID = 0x0101021b（属性值类型 TYPE_INT（0x10）或 TYPE_FIRSTINT（0x08），data 即整数）。
 * - android:versionName 资源 ID = 0x0101021c（TYPE_STRING（0x03），data 是字符串池索引）。
 * - 字符串池 RES_STRING_POOL = 0x0001，含 UTF-8 / UTF-16 字符串数组；可能整体被 deflate 压缩（flag 位 1<<15）。
 *
 * 返回 { versionName, versionCode }；解析失败返回空串（由调用方回退手填值）。
 */
/**
 * 解析 APK 安装包内的二进制 AndroidManifest.xml，提取 versionName / versionCode。
 * 纯 Node 实现，不依赖 Android SDK / aapt。
 *
 * 布局要点（经验证）：
 * - APK 是 ZIP。用 findZipEntry 在 EOCD 中定位 AndroidManifest.xml 本地数据。
 * - 二进制 XML 由 chunk 组成：chunk 头 = type(u16)+headerSize(u16)+size(u32)。
 * - StringPool(0x0001)：字符串用「偏移表 + UTF-16」布局。
 *     - 偏移表紧跟 header 之后，u32[count]，每项 = 相对字符串数据区的字节偏移；
 *     - 字符串数据区起点 = chunkOff + stringsStart；
 *     - 每条字符串 = u16 字符数 + 字符数*2 的 UTF-16LE 字节。
 * - StartElement(0x0102)：ns(4)@16 + name(4)@20 + attrStart(2)@24 + attrSize(2)@26 + attrCount(2)@28 … 属性区
 *     - 属性记录 20 字节 = ns(4)+name(4)@4+rawValue(4)@12+typedValue(8)@16（size2+res0+type1@14+data4@16）
 * - android:versionCode 框架 ID = 0x0101021b，android:versionName = 0x0101021c（标准 APK 走此路径）。
 * - 部分 aapt2 产物属性名编码异常（非标准），故加启发式兜底：从根 <manifest> 属性值里挑
 *   纯整数(→versionCode) / 带点版本串(→versionName)。
 *
 * 返回 { versionName, versionCode }；解析失败返回空串（由调用方回退手填值）。
 */
function parseApkVersion(apkBuffer) {
    try {
        // 用 adm-zip 解 APK（标准 ZIP 解析，处理 extra/comment/ZIP64 等边界），取出二进制 AndroidManifest.xml
        const zip = new AdmZip(apkBuffer);
        const entry = zip.getEntry('AndroidManifest.xml');
        if (!entry) return { versionName: '', versionCode: '' };
        const manifest = entry.getData();

        const dv = new DataView(manifest.buffer, manifest.byteOffset, manifest.byteLength);
        const u16 = (o) => dv.getUint16(o, true);
        const u32 = (o) => dv.getUint32(o, true);
        const u8 = (o) => dv.getUint8(o);

        const stringPools = [];
        let off = 8;
        while (off + 8 <= manifest.length) {
            const type = u16(off);
            const size = u32(off + 4);
            if (size < 8 || off + size > manifest.length) break;
            if (type === 0x0001) stringPools.push(parseStringPool(manifest, off, size));
            off += size;
        }
        const pool = stringPools[0] || [];
        const getStr = (idx) => (idx >= 0 && idx < pool.length) ? pool[idx] : '';

        off = 8;
        while (off + 8 <= manifest.length) {
            const type = u16(off);
            const size = u32(off + 4);
            if (size < 8 || off + size > manifest.length) break;
            if (type === 0x0102) {
                const name = u32(off + 20);
                const elemName = (name < pool.length) ? pool[name] : '';
                if (elemName === 'manifest') {
                    const attrStart = u16(off + 24);
                    const attrSize = u16(off + 26);
                    const attrCount = u16(off + 28);
                    // 属性数组起点：元素头 = ResChunk_header(8) + lineNumber/comment(8) = 16，再加 attributeStart
                    const attrBase = off + 16 + attrStart;
                    let versionCode = '', versionName = '';
                    // aapt2 编译后 versionCode/versionName 的资源 ID 高 16 位会被置 0，裸 ID 不稳定
                    // （debug 包里 versionCode=0x1b，release 包里却变成 0x1a；裸 0x1b 在两包中含义相反），
                    // 因此不能单纯依赖低字节匹配。策略：完整 ID 直接命中；否则对裸 ID 用「值语义」消歧
                    // —— versionName 必为点分版本串（如 1.0.2），versionCode 必为纯整数。
                    const isDotVersion = (s) => typeof s === 'string' && /^\d+\.\d+/.test(s.trim());
                    const isPlainInt = (s) => typeof s === 'string' && /^\d+$/.test(s.trim());
                    let codeCand = null, nameCand = null;
                    for (let i = 0; i < attrCount; i++) {
                        const aOff = attrBase + i * attrSize;
                        const aName = u32(aOff + 4);    // 完整属性 ID（32 位）
                        const aType = u8(aOff + 15);    // typedValue.type（1 字节）
                        const aData = u32(aOff + 16);    // typedValue.data
                        // 取出属性值（TYPE_STRING=0x03 时去字符串池，否则当作整数）
                        const val = (aType === 0x03) ? getStr(aData)
                                    : String(aData >>> 0);
                        if (aName === 0x0101021b) {        // 标准 android:versionCode
                            codeCand = val;
                        } else if (aName === 0x0101021c) { // 标准 android:versionName
                            nameCand = val;
                        } else if (aName === 0x0000001a || aName === 0x0000001b || aName === 0x0000001c) {
                            // aapt2 裸 ID：用值语义消歧（裸 0x1b 在 debug=code、release=name，必须靠值判断）
                            if (isDotVersion(val)) {
                                nameCand = nameCand || val;
                            } else if (isPlainInt(val)) {
                                codeCand = codeCand || val;
                            }
                        }
                    }
                    versionCode = codeCand || '';
                    versionName = nameCand || '';
                    return { versionCode, versionName };
                }
            }
            off += size;
        }
        return { versionName: '', versionCode: '' };
    } catch (e) {
        console.error('[parseApkVersion] 解析失败:', e.message);
        return { versionName: '', versionCode: '' };
    }
}

/**
 * 解析 StringPool chunk（偏移表 + UTF-16 布局；支持 UTF-8 flag 与 deflate 压缩 flag）。
 */
function parseStringPool(buf, chunkOff, chunkSize) {
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const u16 = (o) => dv.getUint16(o, true);
    const u32 = (o) => dv.getUint32(o, true);
    const headerSize = u16(chunkOff + 2);
    const stringCount = u32(chunkOff + 8);
    const flags = u32(chunkOff + 16);
    const stringsStart = u32(chunkOff + 20);
    const isUtf8 = (flags & (1 << 8)) !== 0;
    const ds = chunkOff + stringsStart;                 // 字符串数据区绝对起点
    const offsetTableStart = chunkOff + headerSize;      // 偏移表（u32[count]）起点
    const strings = [];
    for (let i = 0; i < stringCount; i++) {
        const strAbs = ds + u32(offsetTableStart + i * 4); // 字符串 i 绝对位置
        if (isUtf8) {
            // aapt2 UTF-8 字符串格式：[utf16Len(u16 或 uleb128)][utf8Len(uleb128)][utf8 字节]
            let pos = strAbs;
            let b0 = buf[pos];
            let utf16Len;
            if ((b0 & 0x80) === 0) { utf16Len = b0; pos += 1; }
            else if ((b0 & 0xc0) === 0x80) { utf16Len = ((b0 & 0x3f) << 8) | buf[pos + 1]; pos += 2; }
            else {
                // 大长度：3 字节 uleb128（aapt2 编码：0x81,0x80,0x04 形式）
                utf16Len = ((b0 & 0x0f) << 16) | (buf[pos + 1] << 8) | buf[pos + 2];
                pos += 3;
            }
            // 读 utf8 字节长度（uleb128）
            let utf8Len = 0, shift = 0;
            while (true) {
                const b = buf[pos++];
                utf8Len |= (b & 0x7f) << shift;
                if ((b & 0x80) === 0) break;
                shift += 7;
            }
            const bytes = buf.subarray(pos, pos + utf8Len);
            strings.push(Buffer.from(bytes).toString('utf8'));
        } else {
            const len = u16(strAbs);                          // u16 字符数
            const strBytes = buf.subarray(strAbs + 2, strAbs + 2 + len * 2);
            strings.push(Buffer.from(strBytes).toString('utf16le'));
        }
    }
    return strings;
}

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

// 默认首页：不再暴露任何接口清单（避免泄露后端 API 列表），直接跳转管理后台登录页。
// /login 已自带「已登录则跳转 /admin」逻辑，复用即可。
app.get('/', (req, res) => {
    return res.redirect('/login');
});

const apiRouter = express.Router();

apiRouter.get('/health', (req, res) => {
    res.json({
        success: true,
        status: 'healthy',
        uptime: process.uptime(),
        memory: process.memoryUsage(),
        timestamp: getChinaTime(),
        dataStats: {
            devices: fs.existsSync(DEVICES_DIR) ? fs.readdirSync(DEVICES_DIR).length : 0,
            storageType: 'JSON File System'
        }
    });
});

apiRouter.post('/device/register', async (req, res) => {
    const { deviceId, deviceName } = req.body;

    console.log(`设备注册请求: deviceId=${deviceId}, deviceName=${deviceName}`);

    // 统一设备档案（唯一权威）：内部已加锁，不再直接读写 registry.json
    const id = deviceId || generateDeviceId();
    const { device, isNew } = await deviceRegistry.upsertDevice(id, deviceName);
    const newDevice = device || { deviceId: id, deviceName: deviceName || deviceRegistry.fallbackName(id) };
    // 下发/补发设备密钥：客户端持久化后用于 WS/API 强身份校验（防冒充）。
    const deviceSecret = await deviceRegistry.getOrCreateSecret(id);

    console.log(`${isNew ? '新设备注册' : '设备已存在'}: ${newDevice.deviceId}`);

    if (isNew) {
        const deviceUsageDir = path.join(USAGE_DIR, newDevice.deviceId);
        if (!fs.existsSync(deviceUsageDir)) {
            fs.mkdirSync(deviceUsageDir, { recursive: true });
        }
    }

    res.json({
        success: true,
        message: isNew ? '设备注册成功' : '设备已存在',
        device: newDevice,
        isNew,
        deviceSecret
    });
});

apiRouter.get('/devices', (req, res) => {
    const devices = deviceRegistry.listAll();

    res.json({
        success: true,
        devices,
        total: devices.length
    });
});

// ---- 远程设备管理接口（管理人员页面使用）----
// 说明：admin 标记由【控制端】在指令（ActionJson.admin）内携带，服务端只转发不覆盖；
// 此处 admins.json 仅用于管理页查询与 admin.query，不参与指令判定。
function requireAdminToken(req, res, next) {
    // 个人自用：取消令牌与来源限制，管理页直接可访问。
    next();
}

// 控制端查询自身是否为管理设备（无需令牌，供客户端进入页面时拉取默认身份）
apiRouter.get('/admin/status', (req, res) => {
    const { deviceId } = req.query;
    if (!deviceId) return res.status(400).json({ success: false, error: '缺少 deviceId' });
    res.json({ success: true, isAdmin: remoteAssist.isAdmin(deviceId) });
});

// 管理页：已注册设备列表（含 admin 标记），需后台页面登录
apiRouter.get('/admin/devices', requireAdminToken, requirePageAuthJson, (req, res) => {
    const devices = deviceRegistry.listAll();
    const admins = remoteAssist.getAllAdmins();
    const list = devices.map(d => ({
        deviceId: d.deviceId,
        deviceName: d.deviceName || '',
        createdAt: d.createdAt || '',
        lastActiveAt: d.lastActiveAt || '',
        isAdmin: remoteAssist.isAdmin(d.deviceId),
        // 「允许 APP 内自切换」：开启后该设备可长按远程设备标题直接修改自己的管理标记
        allowSelfSwitch: !!(admins[d.deviceId] && admins[d.deviceId].allowSelfSwitch),
        points: remoteAssist.getPoints(d.deviceId).balance,
    }));
    res.json({ success: true, devices: list, total: list.length });
});

// 管理页：设置/取消管理设备，需后台页面登录
apiRouter.post('/admin/device', requireAdminToken, requirePageAuthJson, (req, res) => {
    const { deviceId, isAdmin } = req.body || {};
    if (!deviceId) return res.status(400).json({ success: false, error: '缺少 deviceId' });
    remoteAssist.setAdmin(deviceId, isAdmin === true || isAdmin === 'true', 'admin_page');
    res.json({ success: true, deviceId, isAdmin: remoteAssist.isAdmin(deviceId) });
});

// 管理页：开启/关闭设备的「允许 APP 内自切换」，需后台页面登录
apiRouter.post('/admin/device/self-switch', requireAdminToken, requirePageAuthJson, (req, res) => {
    const { deviceId, allow } = req.body || {};
    if (!deviceId) return res.status(400).json({ success: false, error: '缺少 deviceId' });
    remoteAssist.setSelfSwitchAllowed(deviceId, allow === true || allow === 'true');
    res.json({ success: true, deviceId, allowSelfSwitch: remoteAssist.isSelfSwitchAllowed(deviceId) });
});

// 管理页：删除设备（换新手机后清理旧设备的全部数据），需后台页面登录
// 清除范围：设备档案（名称/密钥/头像版本）、应用使用记录、信任绑定（双向）、管理标记/自切换、
//           积分、套餐、被控码登记、头像文件、截图快照、剪贴板、聊天图片、闪照回收站、历史会话与审计留痕
// 顺序：先清远程协助体系（终止会话→踢下线→各持久化数据，切断写入源），再删文件类数据，最后删设备档案。
// 全程幂等：任何一步失败都会返回错误与已删清单，直接重试即可。
apiRouter.post('/admin/device/delete', requireAdminToken, requirePageAuthJson, async (req, res) => {
    const { deviceId } = req.body || {};
    if (!deviceId || typeof deviceId !== 'string') {
        return res.status(400).json({ success: false, error: '缺少 deviceId' });
    }
    const id = deviceId.trim();
    if (!id || id.length > 128) {
        return res.status(400).json({ success: false, error: 'deviceId 非法' });
    }

    // 与上传落盘一致的目录名 sanitize（防路径穿越）；resolve 后必须仍在数据根目录内
    const safe = id.replace(/[^a-zA-Z0-9_-]/g, '_');
    const resolvedIn = (root, name) => {
        const rootAbs = path.resolve(root);
        const p = path.resolve(rootAbs, name);
        return (p !== rootAbs && p.startsWith(rootAbs + path.sep)) ? p : null;
    };
    const removed = {};
    const rmDir = (key, root, name) => {
        const p = resolvedIn(root, name);
        if (!p) { removed[key] = 'skipped_invalid_path'; return; }
        try {
            if (fs.existsSync(p)) { fs.rmSync(p, { recursive: true, force: true }); removed[key] = 'deleted'; }
            else removed[key] = 'not_found';
        } catch (e) { removed[key] = 'error: ' + (e && e.message); }
    };
    const rmFile = (key, p) => {
        const pAbs = resolvedIn(path.dirname(p), path.basename(p));
        if (!pAbs) { removed[key] = 'skipped_invalid_path'; return; }
        try {
            if (fs.existsSync(pAbs)) { fs.unlinkSync(pAbs); removed[key] = 'deleted'; }
            else removed[key] = 'not_found';
        } catch (e) { removed[key] = 'error: ' + (e && e.message); }
    };

    // ① 远程协助体系：终止会话 → 踢下线 → 信任/管理/积分/订阅/控制码/历史留痕
    try { removed.remote = await remoteAssist.purgeDevice(id); }
    catch (e) { removed.remote = 'error: ' + (e && e.message); }

    // ② 文件类数据（目录名规则与各自上传接口落盘时完全一致）
    rmDir('usage', USAGE_DIR, id);                                  // 应用使用记录（按日 JSON）
    rmFile('avatar', path.join(AVATAR_DIR, `${id}.jpg`));           // 设备头像（当前）
    rmDir('avatarVersions', AVATAR_DIR, safe);                      // 设备头像（历史版本归档目录）
    rmDir('snapshots', SNAPSHOT_DIR, safe);                         // 截图快照 + 拍照照片（含 .meta）
    rmDir('clipboards', CLIPBOARD_DIR, safe);                       // 剪贴板
    rmDir('chatImages', CHAT_IMAGE_DIR, id);                        // 聊天图片
    rmDir('chatImagesRecycle', CHAT_IMAGE_RECYCLE_DIR, id);         // 闪照回收站（隐私边界：一并清除）

    // ③ 设备档案（最后删：中途的读路径对无档案均有兜底，不影响其他设备）
    try { removed.registry = await deviceRegistry.removeDevice(id) ? 'deleted' : 'not_found'; }
    catch (e) { removed.registry = 'error: ' + (e && e.message); }

    console.log(`[admin] 设备已删除 id=...${id.slice(-8)} removed=${JSON.stringify(removed)}`);
    res.json({ success: true, deviceId: id, removed });
});

// 管理页：查询指定设备的积分余额与变动明细（含后台调整备注），需后台页面登录
apiRouter.get('/admin/points', requireAdminToken, requirePageAuthJson, (req, res) => {
    const { deviceId } = req.query;
    if (!deviceId) return res.status(400).json({ success: false, error: '缺少 deviceId' });
    const p = remoteAssist.getPoints(deviceId);
    res.json({ success: true, deviceId, balance: p.balance, history: p.history || [] });
});

// 管理页：手动为设备增减积分（正=奖励 / 负=扣除），支持备注，需后台页面登录
apiRouter.post('/admin/points/adjust', requireAdminToken, requirePageAuthJson, (req, res) => {
    const { deviceId, delta, note } = req.body || {};
    if (!deviceId) return res.status(400).json({ success: false, error: '缺少 deviceId' });
    const d = Number(delta);
    if (!Number.isFinite(d) || d === 0) {
        return res.status(400).json({ success: false, error: '积分数量必须为非零数字' });
    }
    const p = remoteAssist.adjustPoints(deviceId, d, note);
    if (!p) return res.status(400).json({ success: false, error: '设备不存在' });
    res.json({ success: true, deviceId, balance: p.balance });
});

apiRouter.put('/device/:deviceId/name', async (req, res) => {
    const { deviceId } = req.params;
    const { deviceName } = req.body;
    
    if (!deviceName || deviceName.trim().length === 0) {
        res.status(400).json({
            success: false,
            error: '设备名称不能为空'
        });
        return;
    }
    
    // 统一设备档案：这是「设备名」的唯一权威写入口（改名）
    await deviceRegistry.setName(deviceId, deviceName.trim());

    // 改名后主动通知在线对端刷新信任列表。
    // 旧实现只写文件不推送，对端只能等对方重连 WS 上报 dname 才看到新名（表现为"改名对方不生效"）。
    try {
        if (typeof remoteAssist.notifyDeviceNameChanged === 'function') {
            remoteAssist.notifyDeviceNameChanged(deviceId);
        }
    } catch (e) {
        console.error('[改名] 通知对端失败:', e && e.message);
    }

    res.json({
        success: true,
        message: '设备名称更新成功',
        device: { deviceId, deviceName: deviceName.trim() }
    });
});

apiRouter.post('/usage/sync', async (req, res) => {
    const { deviceId, deviceName, records, deletedIds } = req.body;
    
    if (!deviceId) {
        res.status(400).json({
            success: false,
            error: '缺少设备ID'
        });
        return;
    }
    
    // 统一设备档案：同步使用记录时若发现未建档设备则自动建档（幂等，不覆盖已有名称）
    const { isNew } = await deviceRegistry.upsertDevice(deviceId, deviceName);
    if (isNew) {
        console.log(`同步时发现新设备，自动注册: ${deviceId}`);
        const deviceUsageDir = path.join(USAGE_DIR, deviceId);
        if (!fs.existsSync(deviceUsageDir)) {
            fs.mkdirSync(deviceUsageDir, { recursive: true });
        }
    }
    
    if (!records || !Array.isArray(records) || records.length === 0) {
        res.json({
            success: true,
            message: '无数据需要同步',
            syncedCount: 0
        });
        return;
    }
    
    const deviceUsageDir = path.join(USAGE_DIR, deviceId);
    if (!fs.existsSync(deviceUsageDir)) {
        fs.mkdirSync(deviceUsageDir, { recursive: true });
    }
    
    const results = {
        added: 0,
        updated: 0,
        deleted: 0
    };
    
    const recordsByDate = {};
    records.forEach(record => {
        const date = formatDate(record.openTime);
        if (!recordsByDate[date]) {
            recordsByDate[date] = [];
        }
        recordsByDate[date].push(record);
    });
    
    for (const [date, dateRecords] of Object.entries(recordsByDate)) {
        const usageFile = path.join(deviceUsageDir, `${date}.json`);
        
        await withFileLock(usageFile, async () => {
            let dailyData = {
                date: date,
                records: [],
                lastSyncAt: getChinaTime()
            };
            
            const existingData = safeReadJSON(usageFile, null);
            if (existingData) {
                dailyData = existingData;
            }
            
            dateRecords.forEach(newRecord => {
                const existingIndex = dailyData.records.findIndex(
                    r => r.recordId === newRecord.recordId
                );
                
                if (existingIndex === -1) {
                    dailyData.records.push(newRecord);
                    results.added++;
                } else {
                    dailyData.records[existingIndex] = newRecord;
                    results.updated++;
                }
            });
            
            if (deletedIds && Array.isArray(deletedIds)) {
                dailyData.records = dailyData.records.filter(
                    r => !deletedIds.includes(r.recordId)
                );
                results.deleted += deletedIds.length;
            }
            
            dailyData.lastSyncAt = getChinaTime();
            safeWriteJSON(usageFile, dailyData);
        });
    }
    
    // 统一设备档案：仅刷新活跃时间
    await deviceRegistry.touch(deviceId);
    
    res.json({
        success: true,
        message: '同步成功',
        results: results,
        syncedAt: getChinaTime()
    });
});

apiRouter.get('/usage/:deviceId/:date', (req, res, next) => {
    const { deviceId, date } = req.params;
    // 「range」「summary」是保留路径：本通配路由注册在前，会先命中并拦截后面两个专用接口。
    if (date === 'range' || date === 'summary') return next();

    const usageFile = path.join(USAGE_DIR, deviceId, `${date}.json`);
    
    if (!fs.existsSync(usageFile)) {
        res.json({
            success: true,
            data: {
                date: date,
                records: [],
                isEmpty: true
            }
        });
        return;
    }
    
    const data = safeReadJSON(usageFile, { date: date, records: [], isEmpty: true });
    
    res.json({
        success: true,
        data: data
    });
});

apiRouter.get('/usage/:deviceId/range', (req, res) => {
    const { deviceId } = req.params;
    const { startDate, endDate } = req.query;
    
    if (!startDate || !endDate) {
        res.status(400).json({
            success: false,
            error: '需要提供startDate和endDate参数'
        });
        return;
    }
    
    const deviceUsageDir = path.join(USAGE_DIR, deviceId);
    
    if (!fs.existsSync(deviceUsageDir)) {
        res.json({
            success: true,
            deviceId: deviceId,
            data: [],
            total: 0
        });
        return;
    }
    
    const allData = [];
    const files = fs.readdirSync(deviceUsageDir);
    
    files.forEach(file => {
        if (file.endsWith('.json') && !file.startsWith('_')) {
            const fileDate = file.replace('.json', '');
            if (fileDate >= startDate && fileDate <= endDate) {
                const filePath = path.join(deviceUsageDir, file);
                const data = safeReadJSON(filePath, null);
                if (data) {
                    allData.push(data);
                }
            }
        }
    });
    
    allData.sort((a, b) => a.date.localeCompare(b.date));
    
    res.json({
        success: true,
        deviceId: deviceId,
        data: allData,
        total: allData.length
    });
});

// 使用记录汇总查询：明细被清理后仍长期保留的关键统计留痕。
// apps 与 lastCompactedAt 沿用旧字段名，新增 device / events / compactedDates / retentionDays。
apiRouter.get('/usage/:deviceId/summary', (req, res) => {
    const { deviceId } = req.params;
    const devDir = path.join(USAGE_DIR, deviceId);
    const s = loadUsageSummary(devDir);
    const list = Object.values(s.apps || {})
        .sort((a, b) => (Number(b.totalDurationMs) || 0) - (Number(a.totalDurationMs) || 0));
    // 活跃天数 = 已归档日期 ∪ 现存日明细；旧版汇总没有 compactedDates，这里补算避免显示 0
    const activeDates = new Set(s.compactedDates || []);
    try {
        for (const f of fs.readdirSync(devDir)) {
            if (f.endsWith('.json') && !f.startsWith('_')) activeDates.add(f.replace(/\.json$/, ''));
        }
    } catch (e) { /* 目录不存在时保持已有值 */ }
    s.device.activeDays = activeDates.size;
    res.json({
        success: true,
        deviceId,
        summary: {
            version: s.version,
            apps: list,
            device: s.device || {},
            events: s.events || {},
            compactedDates: s.compactedDates || [],
            lastCompactedAt: s.lastCompactedAt || null,
            retentionDays: USAGE_TTL_MS / 86400000,
            note: 'apps[].daily 为按日压缩留痕，可用于趋势/周月聚合；超过 retentionDays 的明细已删除'
        }
    });
});

// ---- 远程协助：订阅套餐设置/查询 ----
apiRouter.post('/remote/subscription', (req, res) => {
    const { deviceId, plan } = req.body || {};
    if (!deviceId) {
        res.status(400).json({ success: false, error: '缺少 deviceId' });
        return;
    }
    if (plan) {
        const allowed = ['free', 'pro', 'flag'];
        if (!allowed.includes(plan)) {
            res.status(400).json({ success: false, error: '非法套餐' });
            return;
        }
        remoteAssist.setSubscription(deviceId, plan);
        res.json({ success: true, message: '套餐已更新', plan });
    } else {
        res.json({ success: true, plan: remoteAssist.getPlan(deviceId) });
    }
});

app.use('/api', apiRouter);

// ===================== MediaMTX 反向代理（方案 A） =====================
// 客户端 WHIP/WHEP 请求打 /mtx/*（HTTPS + TOFU 信任），本服务转发到内部 MediaMTX（明文，仅本机/内网可达）。
// 媒体（RTP/DTLS-SRTP）不经此处、直连 MediaMTX，本来已加密；此处只把「承载解密指纹的信令」也加密。
// 关键：改写 MediaMTX 返回的 Location 头（/starclick 前缀换成 /mtx），否则客户端停流 DELETE 会打到 127.0.0.1 而失败。
const mtxTarget = (() => {
    try {
        const u = new URL((process.env.MEDIAMTX_BASE || 'http://127.0.0.1:8889/starclick').replace(/\/+$/, ''));
        return { hostname: u.hostname, port: u.port ? parseInt(u.port, 10) : 8889, pathPrefix: u.pathname || '/starclick' };
    } catch (e) {
        return { hostname: '127.0.0.1', port: 8889, pathPrefix: '/starclick' };
    }
})();
function proxyToMtx(req, res) {
    // /mtx/foo -> <pathPrefix>/foo（保留 query）
    const targetPath = req.url.replace(/^\/mtx(\/|$)/, (m, g) => mtxTarget.pathPrefix + (g || ''));
    const options = {
        hostname: mtxTarget.hostname,
        port: mtxTarget.port,
        path: targetPath,
        method: req.method,
        headers: Object.assign({}, req.headers, { host: `${mtxTarget.hostname}:${mtxTarget.port}` }),
    };
    const proxyReq = http.request(options, (proxyRes) => {
        res.statusCode = proxyRes.statusCode;
        for (const [k, v] of Object.entries(proxyRes.headers)) {
            const lk = k.toLowerCase();
            if (lk === 'location') {
                try {
                    const u = new URL(v, `http://${mtxTarget.hostname}:${mtxTarget.port}`);
                    if (u.pathname.startsWith(mtxTarget.pathPrefix)) {
                        const re = new RegExp('^' + mtxTarget.pathPrefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
                        res.setHeader('location', u.pathname.replace(re, '/mtx') + u.search);
                        continue;
                    }
                } catch (e) {}
            }
            if (!/^(transfer-encoding|connection|keep-alive)$/i.test(lk)) {
                res.setHeader(k, v);
            }
        }
        proxyRes.pipe(res);
    });
    proxyReq.on('error', (e) => {
        console.error('[mtx-proxy] 转发失败:', e.message);
        if (!res.headersSent) { res.statusCode = 502; res.setHeader('content-type', 'text/plain'); }
        res.end('Bad Gateway');
    });
    // 上游超时保护：MediaMTX 无响应时避免长时间挂死占用连接。
    proxyReq.setTimeout(10000, () => {
        console.error('[mtx-proxy] 上游超时');
        if (!res.headersSent) { res.statusCode = 504; res.setHeader('content-type', 'text/plain'); }
        res.end('Gateway Timeout');
        proxyReq.destroy();
    });
    req.pipe(proxyReq);
}
app.all(/^\/mtx\//, proxyToMtx);

// ---- 远程快照：图片静态托管 + 上传接口 ----
// 静态托管：/snapshots/<deviceId>/<file> 可直接访问
app.use('/snapshots', (req, res, next) => {
    console.log(`[snapshot.get] ${req.method} ${req.originalUrl}`);
    // 阻止直接访问持久化标记文件（.meta），避免泄露「是否已持久化」并防止被篡改
    if (req.path.endsWith('.meta')) { res.status(404).end(); return; }
    next();
});
app.use('/snapshots', express.static(SNAPSHOT_DIR, {
    setHeaders: (res) => {
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Cache-Control', 'no-cache');
    }
}));

// 被控端上传快照（base64 JSON，零额外依赖）：{ deviceId, peerId, data, ext, prefix }
// prefix：snap=截图快照（默认）/ cam=拍照照片，用于资产管理页分类展示
app.post('/api/remote/snapshot/upload', (req, res) => {
    try {
        const { deviceId, data, ext, prefix } = req.body || {};
        if (!deviceId || !data) {
            res.status(400).json({ ok: false, reason: '缺少 deviceId 或 data' });
            return;
        }
        const base64 = String(data).replace(/^data:image\/\w+;base64,/, '');
        const buf = Buffer.from(base64, 'base64');
        if (!buf || buf.length === 0) {
            res.status(400).json({ ok: false, reason: '图片数据为空' });
            return;
        }
        const safeDevice = String(deviceId).replace(/[^a-zA-Z0-9_-]/g, '_');
        const deviceDir = path.join(SNAPSHOT_DIR, safeDevice);
        if (!fs.existsSync(deviceDir)) fs.mkdirSync(deviceDir, { recursive: true });
        const ts = Date.now();
        const extension = (ext === 'png') ? 'png' : 'jpg';
        const safePrefix = (prefix === 'cam') ? 'cam' : 'snap';
        const fileName = `${safePrefix}_${ts}.${extension}`;
        const filePath = path.join(deviceDir, fileName);
        fs.writeFileSync(filePath, buf);
        // 返回相对路径，由客户端用其 baseUrl 拼接完整访问地址
        const url = `/snapshots/${safeDevice}/${fileName}`;
        console.log(`[snapshot] 收到快照 device=${safeDevice} size=${buf.length} url=${url}`);
        res.json({ ok: true, url });
    } catch (e) {
        console.error('[snapshot] 上传失败:', e);
        res.status(500).json({ ok: false, reason: '服务端保存失败: ' + e.message });
    }
});

// 持久化保存：把指定快照标记为「不自动删除」，写入同名 .meta（{persisted:true}）。
// 标记后 cleanupSnapshots 会跳过它，URL 保持不变（不重命名，避免已有引用 404）。
// 鉴权：与上传接口一致（设备级，无页面登录）；deviceId/file 均做净化与目录越界校验。
app.post('/api/remote/snapshot/persist', (req, res) => {
    try {
        const { deviceId, file } = req.body || {};
        if (!deviceId || !file) return res.status(400).json({ ok: false, reason: '缺少 deviceId 或 file' });
        const safeDevice = String(deviceId).replace(/[^a-zA-Z0-9_-]/g, '_');
        // 仅允许纯文件名（basename），杜绝路径穿越
        const base = path.basename(String(file));
        if (base !== String(file)) return res.status(400).json({ ok: false, reason: '非法文件名' });
        const root = path.resolve(SNAPSHOT_DIR);
        const dir = path.resolve(SNAPSHOT_DIR, safeDevice);
        const src = path.join(dir, base);
        if (dir !== root && !dir.startsWith(root + path.sep)) return res.status(400).json({ ok: false, reason: '非法设备目录' });
        if (!fs.existsSync(src) || !fs.statSync(src).isFile()) return res.status(404).json({ ok: false, reason: '快照不存在' });
        fs.writeFileSync(src + '.meta', JSON.stringify({ persisted: true, persistedAt: Date.now() }));
        console.log(`[snapshot] 持久化保存 device=${safeDevice} file=${base}`);
        res.json({ ok: true, url: `/snapshots/${safeDevice}/${base}` });
    } catch (e) {
        console.error('[snapshot] 持久化失败:', e);
        res.status(500).json({ ok: false, reason: '持久化失败: ' + e.message });
    }
});

// ==================== 聊天图片：上传 / 静态托管 / 闪照回收站 ====================
// 设计要点：
// - 只传 URL 不传二进制（WS 通道的离线互动消息是内存暂存，不适合承载大图）；
// - 客户端负责压缩（或按用户选择发原图），服务端**只做校验不重压缩**：
//   既避免 jimp 处理大图时的内存/耗时尖峰，也让「原图」语义真正成立；
// - 闪照不做物理删除：查看方查看完毕后调用 /api/chat/image/recycle 把文件**移动到回收站目录**，
//   使其在 /chat_images 静态路由下再也取不到（用户层面不可再查看），服务端仍保留源文件备用。
const CHAT_IMAGE_DIR = path.join(DATA_DIR, 'chat_images');
const CHAT_IMAGE_RECYCLE_DIR = path.join(DATA_DIR, 'chat_images_recycle');
fs.mkdirSync(CHAT_IMAGE_DIR, { recursive: true });
fs.mkdirSync(CHAT_IMAGE_RECYCLE_DIR, { recursive: true });

// 单图上限：略高于客户端「原图阈值 10MB」，给 EXIF/封装差异留余量
const CHAT_IMAGE_MAX_BYTES = 20 * 1024 * 1024;
const chatImageUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: CHAT_IMAGE_MAX_BYTES, files: 1 }
});
// 轻量滥用防护（同 IP 频率）
const CHAT_IMAGE_RATE_WINDOW = 60 * 1000;
const CHAT_IMAGE_RATE_MAX = 30;
const chatImageHits = new Map();
function chatImageUploadAllowed(ip) {
    const now = Date.now();
    const arr = (chatImageHits.get(ip) || []).filter(t => now - t < CHAT_IMAGE_RATE_WINDOW);
    arr.push(now);
    chatImageHits.set(ip, arr);
    if (chatImageHits.size > 5000) chatImageHits.clear();
    return arr.length <= CHAT_IMAGE_RATE_MAX;
}

// ==================== 聊天图片缩略图（惰性生成 + 磁盘缓存） ====================
// 背景：聊天记录搜索「图片」页签是 3 列网格、每页 60 张，而客户端 RemoteImageLoader 会把
// **整张原图**下载下来再本地降采样（单页实测可达 18MB+）。这里由服务端提供长边 320px 的缩略图
// （约 15~25KB/张），网格只拉缩略图 → 单页流量降到约 1.2MB（省约 93%）。
//
// 为什么是「惰性生成」而不是「上传时生成」：
// ① 上传路径零改动，保住「服务端只做校验不重压缩」的设计原则（上传延迟/内存尖峰都不变）；
// ② 历史图片首次被浏览时自动生成，**不需要迁移脚本**（本项目存量图片全部自动覆盖）；
// ③ 家庭量级下首次生成的 jimp 开销（每张约 100~400ms，一次性）完全无感。
//
// URL 派生约定（客户端无需新增数据库字段 / Room 迁移，老消息立即生效）：
//   原图 /chat_images/<设备>/<文件>  →  缩略 /chat_images/thumb/<设备>/<文件>
const CHAT_THUMB_LONG_EDGE = 320;
const CHAT_THUMB_QUALITY = 72;

/** 缩略图落盘路径：与原图同目录，命名 `<原文件名去扩展名>_thumb.jpg`（统一 JPEG） */
function chatThumbPathFor(rel) {
    const dir = path.dirname(rel);
    const base = path.basename(rel);
    const dot = base.lastIndexOf('.');
    const stem = dot > 0 ? base.substring(0, dot) : base;
    return path.join(CHAT_IMAGE_DIR, dir === '.' ? '' : dir, `${stem}_thumb.jpg`);
}

/** 同名缩略图生成的在途去重：并发请求同一张图只真正生成一次（其余等待同一 Promise） */
const chatThumbInflight = new Map();

function sendChatThumb(res, file) {
    res.setHeader('Content-Type', 'image/jpeg');
    // 内容由文件名（时间戳+随机）唯一确定，不会变更 → 可长缓存
    res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.sendFile(file);
}

app.get('/chat_images/thumb/*', async (req, res) => {
    try {
        const rel = String(req.params[0] || '').split('?')[0];
        const abs = safeChatRelative(rel);                 // 复用现成的目录穿越防护
        if (!abs) return res.status(400).type('text/plain').send('非法图片地址');
        const thumb = chatThumbPathFor(rel);
        // ① 已生成过 → 直接发
        if (fs.existsSync(thumb)) return sendChatThumb(res, thumb);
        // ② 源文件已不存在（闪照已回收 / 已手动清理）→ 404（客户端按现有逻辑显示占位图标）
        if (!fs.existsSync(abs)) return res.status(404).type('text/plain').send('图片不存在或已清理');
        // ③ 惰性生成（同名在途合并）
        let task = chatThumbInflight.get(rel);
        if (!task) {
            task = (async () => {
                try {
                    // sanitizeImageBuffer：部分 PNG 在 IEND 后带多余字节会让 jimp 的 pngjs 解析失败
                    const img = await Jimp.read(sanitizeImageBuffer(fs.readFileSync(abs)));
                    img.scaleToFit(CHAT_THUMB_LONG_EDGE, CHAT_THUMB_LONG_EDGE);   // 等比缩放，长边封顶
                    img.quality(CHAT_THUMB_QUALITY);
                    await img.writeAsync(thumb);
                    return true;
                } catch (e) {
                    console.error(`[chat.image] 缩略图生成失败 ${rel}: ${e.message}`);
                    return false;
                } finally {
                    chatThumbInflight.delete(rel);
                }
            })();
            chatThumbInflight.set(rel, task);
        }
        const ok = await task;
        if (!ok || !fs.existsSync(thumb)) return res.status(500).type('text/plain').send('缩略图生成失败');
        return sendChatThumb(res, thumb);
    } catch (e) {
        console.error('[chat.image] 缩略图接口异常:', e.message);
        return res.status(500).type('text/plain').send('缩略图服务异常');
    }
});

// 静态托管：/chat_images/<deviceId>/<file>
app.use('/chat_images', express.static(CHAT_IMAGE_DIR, {
    setHeaders: (res) => {
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Cache-Control', 'public, max-age=86400');
    }
}));

function safeChatRelative(rel) {
    // 仅允许 chat_images 目录下的相对路径，杜绝 ../ 目录穿越
    const abs = path.resolve(CHAT_IMAGE_DIR, rel);
    if (abs !== CHAT_IMAGE_DIR && !abs.startsWith(CHAT_IMAGE_DIR + path.sep)) return null;
    return abs;
}

app.post('/api/chat/image/upload', chatImageUpload.single('image'), async (req, res) => {
    try {
        if (!chatImageUploadAllowed(req.ip || req.connection?.remoteAddress || 'unknown')) {
            return res.status(429).json({ ok: false, reason: '上传过于频繁，请稍后再试' });
        }
        if (!req.file) return res.status(400).json({ ok: false, reason: '未收到图片' });
        const mime = req.file.mimetype || '';
        if (!mime.startsWith('image/')) return res.status(400).json({ ok: false, reason: '仅支持图片文件' });

        const deviceId = String(req.body?.deviceId || req.query?.deviceId || 'unknown')
            .replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 64) || 'unknown';
        const buf = req.file.buffer;
        if (!buf || buf.length === 0) return res.status(400).json({ ok: false, reason: '图片数据为空' });

        // 动图（GIF / APNG）原样落盘，保持动画；静态图与 JPEG 同样原样落盘（客户端已完成压缩决策）
        const ext = mime === 'image/gif' ? 'gif'
            : mime === 'image/png' ? 'png'
                : mime === 'image/webp' ? 'webp' : 'jpg';
        const dir = path.join(CHAT_IMAGE_DIR, deviceId);
        fs.mkdirSync(dir, { recursive: true });
        const fileName = `${Date.now()}_${crypto.randomBytes(4).toString('hex')}.${ext}`;
        fs.writeFileSync(path.join(dir, fileName), buf);
        const url = `/chat_images/${deviceId}/${fileName}`;
        console.log(`[chat.image] 上传 device=${deviceId} size=${buf.length} mime=${mime} url=${url}`);
        res.json({ ok: true, url, size: buf.length });
    } catch (e) {
        console.error('[chat.image] 上传失败:', e);
        res.status(500).json({ ok: false, reason: '服务端保存失败: ' + e.message });
    }
});

// 闪照回收：把已查看的闪照从 chat_images 移到 chat_images_recycle（保留目录结构）。
// 语义：用户层面不可再查看（静态路由下 404），服务端仍保留源文件，便于后续功能复用。
app.post('/api/chat/image/recycle', express.json({ limit: '1mb' }), (req, res) => {
    try {
        const rawUrl = String(req.body?.url || '');
        const marker = '/chat_images/';
        const idx = rawUrl.indexOf(marker);
        if (idx < 0) return res.status(400).json({ ok: false, reason: '非聊天图片地址' });
        const rel = rawUrl.substring(idx + marker.length).split('?')[0];
        const abs = safeChatRelative(rel);
        if (!abs) return res.status(400).json({ ok: false, reason: '非法图片地址' });
        if (!fs.existsSync(abs)) {
            // 已被回收过（或已清理）：视为成功，保证客户端状态机可收敛
            return res.json({ ok: true, recycled: false, reason: '文件已不存在' });
        }
        const relDir = path.dirname(rel);
        const destDir = path.join(CHAT_IMAGE_RECYCLE_DIR, relDir === '.' ? '' : relDir);
        fs.mkdirSync(destDir, { recursive: true });
        const dest = path.join(destDir, path.basename(rel));
        fs.renameSync(abs, dest);
        // 同步搬走**缩略图**（若已生成）：原图虽已移出静态目录，但缩略图仍躺在 chat_images 下，
        // 会导致「已回收的闪照仍可通过 /chat_images/thumb/... 取到清晰图」——闪照语义直接失效。
        const thumb = chatThumbPathFor(rel);
        if (fs.existsSync(thumb)) {
            try {
                fs.renameSync(thumb, path.join(destDir, path.basename(thumb)));
            } catch (e) {
                console.warn(`[chat.image] 缩略图回收失败 ${rel}: ${e.message}`);
            }
        }
        console.log(`[chat.image] 闪照回收 ${rel}`);
        res.json({ ok: true, recycled: true });
    } catch (e) {
        console.error('[chat.image] 回收失败:', e);
        res.status(500).json({ ok: false, reason: '回收失败: ' + e.message });
    }
});

// 过期清理：普通聊天图**强制永久保留**（2026-11-20）。
// 此前 CHAT_IMAGE_TTL_DAYS 可由环境变量覆盖，部署侧注入 30 导致普通聊天图满一个月被自动删除；
// 现在不再读取该变量，彻底关闭普通聊天图的自动清理，需清理时用后台资产管理页手动删除。
// 其它目录仍可用环境变量开启自动清理（单位天，<=0 或留空 = 永不清理）：
//   CHAT_IMAGE_RECYCLE_TTL_DAYS 闪照回收站，默认 90 天（闪照语义是「阅后即焚」，源文件最终应消失）
function chatTtlDaysToMs(envVal, defDays) {
    const raw = (envVal === undefined || envVal === '') ? String(defDays) : envVal;
    const n = parseInt(raw, 10);
    return Number.isFinite(n) && n > 0 ? n * 24 * 3600 * 1000 : 0;   // 0 = 永不清理
}
const CHAT_IMAGE_TTL_MS = 0;
const CHAT_IMAGE_RECYCLE_TTL_MS = chatTtlDaysToMs(process.env.CHAT_IMAGE_RECYCLE_TTL_DAYS, 90);
// 远程快照（截图/拍照）默认 1 天自动清理；被「持久化保存」(.meta 标记) 的快照跳过清理
const SNAPSHOT_TTL_MS = chatTtlDaysToMs(process.env.SNAPSHOT_TTL_DAYS, 1);
// 使用记录（usage）默认保留 14 天；超过 TTL 的每日明细在删除前压缩归档进设备级 _summary.json（关键统计长期留痕）。
const USAGE_TTL_MS = chatTtlDaysToMs(process.env.USAGE_TTL_DAYS, 14);
if (CHAT_IMAGE_TTL_MS > 0 || CHAT_IMAGE_RECYCLE_TTL_MS > 0 || SNAPSHOT_TTL_MS > 0 || USAGE_TTL_MS > 0) {
    console.log(`[cleanup] 自动清理已开启：聊天图 ${CHAT_IMAGE_TTL_MS / 86400000} 天 / 回收站 ${CHAT_IMAGE_RECYCLE_TTL_MS / 86400000} 天 / 快照 ${SNAPSHOT_TTL_MS / 86400000} 天 / 使用记录 ${USAGE_TTL_MS / 86400000} 天`);
} else {
    console.log('[cleanup] 自动清理已关闭（图片永久保留；如需清理用后台资产管理页手动删除）');
}
function cleanupOldFiles(dir, ttlMs) {
    if (ttlMs <= 0) return;          // 关闭时直接返回，避免每 6 小时无谓的同步磁盘遍历
    if (!fs.existsSync(dir)) return;
    const now = Date.now();
    const walk = (d) => {
        let entries = [];
        try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return; }
        for (const ent of entries) {
            const p = path.join(d, ent.name);
            if (ent.isDirectory()) { walk(p); continue; }
            try {
                const st = fs.statSync(p);
                if (now - st.mtimeMs > ttlMs) {
                    console.log(`[cleanup] 自动删除过期文件: ${p} (${Math.round((now - st.mtimeMs) / 86400000)} 天, TTL ${Math.round(ttlMs / 86400000)} 天)`);
                    fs.unlinkSync(p);
                }
            } catch (e) { /* 忽略单个文件清理失败 */ }
        }
    };
    walk(dir);
}

// 快照自动清理：默认 1 天；被「持久化保存」(同名 .meta 文件 persisted:true) 标记的快照跳过，永不过期。
function cleanupSnapshots() {
    if (SNAPSHOT_TTL_MS <= 0) return;
    if (!fs.existsSync(SNAPSHOT_DIR)) return;
    const now = Date.now();
    const walk = (d) => {
        let entries = [];
        try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { return; }
        for (const ent of entries) {
            const p = path.join(d, ent.name);
            if (ent.isDirectory()) { walk(p); continue; }
            if (ent.name.endsWith('.meta')) continue; // 持久化标记文件本身不删
            // 已持久化保存的快照跳过自动清理
            try {
                const metaRaw = fs.readFileSync(p + '.meta', 'utf8');
                const meta = JSON.parse(metaRaw);
                if (meta && meta.persisted === true) continue;
            } catch (e) { /* 无 meta = 未持久化，继续走 TTL 判断 */ }
            try {
                const st = fs.statSync(p);
                if (now - st.mtimeMs > SNAPSHOT_TTL_MS) {
                    fs.unlinkSync(p);
                    console.log(`[snapshot] 自动清理过期快照: ${p}`);
                }
            } catch (e) { /* 忽略单个文件清理失败 */ }
        }
    };
    walk(SNAPSHOT_DIR);
}

// ===== 使用记录（usage）自动清理 + 明细压缩归档 =====
// 默认保留 14 天；超过 TTL 的每日明细在删除前，压缩归档进设备级 _summary.json。
// 归档目标：明细可删，但后续统计所需的关键信息必须长期保留：
//   每个 APP 累计时长/次数/首次与上次使用时间/按日汇总；设备级总量/活跃天数/首末记录时间；
//   以及 SCREEN_ON / SCREEN_OFF 等所有 recordType 的事件计数（零丢弃）。
// 结构带 version + compactedDates，旧版 _summary.json（只有 apps）会自动补齐，且归档幂等。
// 注意：判断过期用文件名日期而非 mtime——sync 会刷新日文件 mtime，用 mtime 会漏删。
const USAGE_SUMMARY_FILE = '_summary.json';
const USAGE_SUMMARY_VERSION = 2;

function normalizeSummary(data) {
    const s = (data && typeof data === 'object') ? data : {};
    if (!s.apps || typeof s.apps !== 'object') s.apps = {};
    if (!s.device || typeof s.device !== 'object') s.device = {};
    if (!s.events || typeof s.events !== 'object') s.events = {};
    if (!Array.isArray(s.compactedDates)) s.compactedDates = [];
    // 旧版 v1 只有 apps：设备级总量从 apps 反推，避免升级后看起来是 0
    if (!Number.isFinite(s.device.totalDurationMs) || !Number.isFinite(s.device.totalOpenCount)) {
        let td = 0, tc = 0;
        for (const a of Object.values(s.apps)) {
            td += Number(a && a.totalDurationMs) || 0;
            tc += Number(a && a.openCount) || 0;
        }
        if (!Number.isFinite(s.device.totalDurationMs)) s.device.totalDurationMs = td;
        if (!Number.isFinite(s.device.totalOpenCount)) s.device.totalOpenCount = tc;
    }
    if (s.device.activeDays == null) s.device.activeDays = s.compactedDates.length;
    for (const a of Object.values(s.apps)) {
        if (!a || typeof a !== 'object') continue;
        if (!a.daily || typeof a.daily !== 'object') a.daily = {};
    }
    s.version = USAGE_SUMMARY_VERSION;
    return s;
}

function loadUsageSummary(devDir) {
    const fp = path.join(devDir, USAGE_SUMMARY_FILE);
    return normalizeSummary(safeReadJSON(fp, null));
}

/** 返回是否写入成功；调用方必须成功后才能删除明细文件，保证「留痕优先于清理」。 */
function saveUsageSummary(devDir, summary) {
    const fp = path.join(devDir, USAGE_SUMMARY_FILE);
    const tmp = fp + '.tmp';
    try {
        fs.writeFileSync(tmp, JSON.stringify(summary));
        fs.renameSync(tmp, fp); // 原子写，避免半写损坏汇总
        return true;
    } catch (e) {
        try { fs.unlinkSync(tmp); } catch (_) {}
        console.error('[usage] 写入汇总失败（明细文件已保留，下轮重试）:', e);
        return false;
    }
}

function numOrZero(v) {
    const n = Number(v);
    return Number.isFinite(n) && n > 0 ? n : 0;
}

/** 把一个日文件压缩进 summary；dateKey 为 YYYY-MM-DD（或无法解析的原文件名）。 */
function accumulateDailyToSummary(dailyData, summary, dateKey) {
    const records = (dailyData && Array.isArray(dailyData.records)) ? dailyData.records : [];
    const s = normalizeSummary(summary);
    let dayDuration = 0, dayOpenCount = 0, dayFirst = null, dayLast = null;
    for (const rec of records) {
        if (!rec || typeof rec !== 'object') continue;
        const type = String(rec.recordType || 'UNKNOWN');
        s.events[type] = (Number(s.events[type]) || 0) + 1;   // 所有记录类型都留计数，零丢弃

        const open = numOrZero(rec.openTime);
        const close = numOrZero(rec.closeTime);
        const last = Math.max(open, close);
        if (open > 0) dayFirst = dayFirst == null ? open : Math.min(dayFirst, open);
        if (last > 0) dayLast = dayLast == null ? last : Math.max(dayLast, last);

        if (type !== 'APP_USAGE') continue;
        const key = rec.packageName || rec.appName;
        if (!key) continue;
        const dur = numOrZero(rec.durationMs);
        let a = s.apps[key];
        if (!a) {
            a = {
                packageName: key, appName: rec.appName || key,
                totalDurationMs: 0, openCount: 0,
                firstUsedAt: null, lastUsedAt: null, lastDurationMs: 0, daily: {}
            };
            s.apps[key] = a;
        }
        if (!a.daily || typeof a.daily !== 'object') a.daily = {};
        if (rec.appName) a.appName = rec.appName;             // 应用名可能变更，取最新一次
        a.totalDurationMs = (Number(a.totalDurationMs) || 0) + dur;
        a.openCount = (Number(a.openCount) || 0) + 1;
        a.lastDurationMs = dur;
        if (open > 0 && (a.firstUsedAt == null || open < a.firstUsedAt)) a.firstUsedAt = open;
        if (last > 0 && (a.lastUsedAt == null || last > a.lastUsedAt)) a.lastUsedAt = last;
        const d = a.daily[dateKey] || { durationMs: 0, openCount: 0 };
        d.durationMs = (Number(d.durationMs) || 0) + dur;
        d.openCount = (Number(d.openCount) || 0) + 1;
        a.daily[dateKey] = d;                                 // 按日留痕，后续可做趋势/周月聚合

        dayDuration += dur;
        dayOpenCount += 1;
    }
    s.device.totalDurationMs = (Number(s.device.totalDurationMs) || 0) + dayDuration;
    s.device.totalOpenCount = (Number(s.device.totalOpenCount) || 0) + dayOpenCount;
    if (dayFirst != null && (s.device.firstRecordAt == null || dayFirst < s.device.firstRecordAt)) s.device.firstRecordAt = dayFirst;
    if (dayLast != null && (s.device.lastRecordAt == null || dayLast > s.device.lastRecordAt)) s.device.lastRecordAt = dayLast;
    if (s.compactedDates.indexOf(dateKey) === -1) s.compactedDates.push(dateKey);
    s.compactedDates.sort();
    s.lastCompactedAt = getChinaTime();
    return s;
}

function dateStrToTs(s) {
    const digits = String(s).replace(/\D/g, '');
    if (digits.length !== 8) return null;
    const y = +digits.slice(0, 4), m = +digits.slice(4, 6), d = +digits.slice(6, 8);
    if (m < 1 || m > 12 || d < 1 || d > 31) return null;
    return new Date(y, m - 1, d).getTime();
}

function cleanupUsage() {
    if (USAGE_TTL_MS <= 0) return;
    if (!fs.existsSync(USAGE_DIR)) return;
    const cutoff = Date.now() - USAGE_TTL_MS;
    let devDirs = [];
    try { devDirs = fs.readdirSync(USAGE_DIR, { withFileTypes: true }); } catch (e) { return; }
    for (const devEnt of devDirs) {
        if (!devEnt.isDirectory()) continue;
        const devDir = path.join(USAGE_DIR, devEnt.name);
        let files = [];
        try { files = fs.readdirSync(devDir); } catch (e) { continue; }
        const dailyFiles = files.filter(f => f.endsWith('.json') && !f.startsWith('_'));
        const pending = [];
        for (const f of dailyFiles) {
            const dateKey = f.replace(/\.json$/, '');
            const ts = dateStrToTs(dateKey);
            // 文件名无法解析（如历史 NaN-NaN-NaN.json）也归档清理，避免永久残留
            if (ts !== null && ts >= cutoff) continue;
            const fp = path.join(devDir, f);
            const data = safeReadJSON(fp, null);
            if (!data) { console.warn(`[usage] 日文件读取失败，保留待下轮重试: ${fp}`); continue; }
            pending.push({ fp, dateKey, already: false, data });
        }
        if (pending.length === 0) continue;

        let summary = loadUsageSummary(devDir);
        for (const p of pending) {
            // 幂等：已归档过的日期只删文件，不再重复累计
            if (summary.compactedDates.indexOf(p.dateKey) !== -1) { p.already = true; continue; }
            summary = accumulateDailyToSummary(p.data, summary, p.dateKey);
        }
        const allDates = new Set(summary.compactedDates);
        for (const f of dailyFiles) allDates.add(f.replace(/\.json$/, ''));
        summary.device.activeDays = allDates.size;
        summary.lastCompactedAt = getChinaTime();

        // 留痕优先：汇总写盘成功后才删除明细；写失败则整批保留，下轮重试。
        if (!saveUsageSummary(devDir, summary)) continue;
        for (const p of pending) {
            try {
                fs.unlinkSync(p.fp);
                console.log(`[usage] 已归档并删除过期日明细: ${p.fp}${p.already ? ' (此前已归档)' : ''}`);
            } catch (e) {
                console.error('[usage] 删除日明细失败（汇总已留痕，下轮会跳过重复累计）:', e);
            }
        }
    }
}

const cleanupTimer = setInterval(() => {
    cleanupOldFiles(CHAT_IMAGE_DIR, CHAT_IMAGE_TTL_MS);
    cleanupOldFiles(CHAT_IMAGE_RECYCLE_DIR, CHAT_IMAGE_RECYCLE_TTL_MS);
    cleanupSnapshots();
    cleanupUsage();
}, 6 * 3600 * 1000);
if (cleanupTimer.unref) cleanupTimer.unref();
setTimeout(() => {
    cleanupOldFiles(CHAT_IMAGE_DIR, CHAT_IMAGE_TTL_MS);
    cleanupOldFiles(CHAT_IMAGE_RECYCLE_DIR, CHAT_IMAGE_RECYCLE_TTL_MS);
    cleanupSnapshots();
    cleanupUsage();
}, 30 * 1000);

// 静态托管：/clipboards/<deviceId>/<file> 可直接访问（远程协助-获取实时剪切板内容）
app.use('/clipboards', (req, res, next) => {
    console.log(`[clipboard.get] ${req.method} ${req.originalUrl}`);
    next();
});
app.use('/clipboards', express.static(CLIPBOARD_DIR, {
    setHeaders: (res) => {
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Cache-Control', 'no-cache');
    }
}));

// 静态托管：/avatars/<deviceId>.jpg 可直接访问（远程协助-设备头像）
app.use('/avatars', express.static(AVATAR_DIR, {
    setHeaders: (res) => {
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Cache-Control', 'no-cache');
    }
}));

// 静态托管：/skins/<skinId>.jpg 气泡皮肤纹理（积分商城图片质感款，2026-10-31）
// 长缓存可设强缓存（素材内容不可变，文件名即版本），但保持与 /avatars 同款简单策略
const SKINS_DIR = path.join(DATA_DIR, 'skins');
fs.mkdirSync(SKINS_DIR, { recursive: true });
app.use('/skins', express.static(SKINS_DIR, {
    setHeaders: (res) => {
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Cache-Control', 'no-cache');
    }
}));

// ---- 表情 Lottie 矢量动画：静态托管（APP 首次渲染时按需下载到沙盒，不打包进 APK）----
// 资源位于 public/qqface-lottie/，由 scripts/build-lottie.js 从 QFace 仓库生成：
//   /lottie/manifest.json  列出所有可用表情 id（数字串数组）
//   /lottie/{id}.json      对应表情的 Lottie 矢量动画
//   /lottie/{id}.tgs       Telegram 动图贴纸（= gzip 压缩的 Lottie JSON），与 .json 等价，客户端下载后就地解压
// 免鉴权（与 /snapshots、/avatars 一致），并对客户端开放。
const LOTTIE_DIR = path.join(__dirname, 'public', 'qqface-lottie');
app.use('/lottie', express.static(LOTTIE_DIR, {
    setHeaders: (res) => {
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Cache-Control', 'public, max-age=86400');
    }
}));

// ---- APP 自动更新：发布页面与安装包下载 ----
// 发布页面（publish.html 等静态资源）
app.use('/public', requirePageAuth, express.static(path.join(__dirname, 'public'), {
    setHeaders: (res) => {
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Cache-Control', 'no-cache');
    }
}));
// 便捷路由：浏览器访问 /publish 直接打开发布页
app.get('/publish', requirePageAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'publish.html'));
});
// 便捷路由：浏览器访问 /admin 直接打开管理人员页
app.get('/admin', requirePageAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});
// 便捷路由：浏览器访问 /assets-admin 直接打开服务端资产管理页（快照/拍照/聊天图片）
app.get('/assets-admin', requirePageAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'assets-admin.html'));
});

// ==================== 服务端资产内容管理（assets-admin.html 使用） ====================
// 分类：snapshot(截图快照 snap_*) / photo(拍照照片 cam_*) / chat(聊天图片) / chat_recycle(闪照回收站)
// 说明：快照与拍照共用 snapshots 目录，靠文件名前缀区分（历史无 cam_ 前缀的文件归入截图快照）；
//      聊天图片/闪照回收站有 TTL 自动清理，但管理页仍提供即时清理入口。
// 鉴权：requirePageAuthJson（与 /admin、/emoji-admin 一致，需登录后台）。
const ASSET_KIND_ROOTS = {
    snapshot: SNAPSHOT_DIR,
    photo: SNAPSHOT_DIR,
    chat: CHAT_IMAGE_DIR,
    chat_recycle: CHAT_IMAGE_RECYCLE_DIR,
};

/** kind + 相对路径 → 绝对路径；严格防目录穿越（resolve 后必须仍在该类目根目录内） */
function assetAbsPath(kind, relPath) {
    const root = ASSET_KIND_ROOTS[kind];
    if (!root || !relPath) return null;
    const abs = path.resolve(root, String(relPath));
    if (abs !== root && !abs.startsWith(root + path.sep)) return null;
    return abs;
}

/** 扫描全部类目资产文件（含设备子目录两级结构），按修改时间倒序 */
function listAssetItems() {
    const items = [];
    // 快照目录：<设备>/<文件>，按文件名前缀分类（cam_=拍照照片，其余=截图快照）
    if (fs.existsSync(SNAPSHOT_DIR)) {
        for (const dev of fs.readdirSync(SNAPSHOT_DIR)) {
            const devDir = path.join(SNAPSHOT_DIR, dev);
            let st; try { st = fs.statSync(devDir); } catch (_) { continue; }
            if (!st.isDirectory()) continue;
            for (const f of fs.readdirSync(devDir)) {
                if (f.endsWith('.meta')) continue; // 持久化标记文件不进资产清单
                let st2; try { st2 = fs.statSync(path.join(devDir, f)); } catch (_) { continue; }
                if (!st2.isFile()) continue;
                items.push({
                    kind: f.startsWith('cam_') ? 'photo' : 'snapshot',
                    device: dev, name: f, relPath: `${dev}/${f}`,
                    url: `/snapshots/${encodeURIComponent(dev)}/${encodeURIComponent(f)}`,
                    size: st2.size, mtime: st2.mtimeMs,
                });
            }
        }
    }
    // 聊天图片 / 闪照回收站：<设备>/<文件>，结构一致；回收站无静态路由（已回收不可查看），仅清理
    for (const [kind, root] of [['chat', CHAT_IMAGE_DIR], ['chat_recycle', CHAT_IMAGE_RECYCLE_DIR]]) {
        if (!fs.existsSync(root)) continue;
        for (const dev of fs.readdirSync(root)) {
            const devDir = path.join(root, dev);
            let st; try { st = fs.statSync(devDir); } catch (_) { continue; }
            if (!st.isDirectory()) continue;
            for (const f of fs.readdirSync(devDir)) {
                // 缩略图（*_thumb.jpg）是原图的派生文件：不进资产清单，避免清单翻倍、占用统计虚高；
                // 清理/删除原图时由 recycle/删除逻辑一并处理，不单独暴露给用户操作
                if (f.endsWith('_thumb.jpg')) continue;
                if (f.endsWith('.meta')) continue; // 快照持久化标记文件不进资产清单
                let st2; try { st2 = fs.statSync(path.join(devDir, f)); } catch (_) { continue; }
                if (!st2.isFile()) continue;
                items.push({
                    kind, device: dev, name: f, relPath: `${dev}/${f}`,
                    url: kind === 'chat' ? `/chat_images/${encodeURIComponent(dev)}/${encodeURIComponent(f)}` : '',
                    size: st2.size, mtime: st2.mtimeMs,
                });
            }
        }
    }
    return items.sort((a, b) => b.mtime - a.mtime);
}

// 资产列表 + 分类统计
app.get('/api/admin/assets/list', requirePageAuthJson, (req, res) => {
    try {
        const items = listAssetItems();
        const stats = { total: { count: items.length, size: 0 }, byKind: {} };
        for (const it of items) {
            stats.total.size += it.size;
            const k = stats.byKind[it.kind] || (stats.byKind[it.kind] = { count: 0, size: 0 });
            k.count++; k.size += it.size;
        }
        res.json({ success: true, items, stats });
    } catch (e) {
        res.status(500).json({ success: false, error: '扫描资产失败: ' + e.message });
    }
});

// 资产删除（多选）：items = [{ kind, relPath }]；返回成功数与失败清单
app.post('/api/admin/assets/delete', requirePageAuthJson, (req, res) => {
    try {
        const list = Array.isArray(req.body && req.body.items) ? req.body.items : [];
        if (list.length === 0) return res.status(400).json({ success: false, error: '缺少删除项' });
        let deleted = 0;
        const failed = [];
        for (const it of list) {
            const abs = assetAbsPath(it.kind, it.relPath);
            if (!abs || !fs.existsSync(abs)) { failed.push(String(it.relPath || '?')); continue; }
            try { fs.unlinkSync(abs); deleted++; }
            catch (e) { failed.push(String(it.relPath || '?')); }
            try { fs.unlinkSync(abs + '.meta'); } catch (_) { /* 无标记文件则忽略 */ }
        }
        console.log(`[assets] 删除 ${deleted} 个资产文件（失败 ${failed.length}）`);
        res.json({ success: true, deleted, failed });
    } catch (e) {
        res.status(500).json({ success: false, error: '删除失败: ' + e.message });
    }
});

// 资产单文件下载
app.get('/api/admin/assets/download', requirePageAuthJson, (req, res) => {
    const abs = assetAbsPath(req.query.kind, req.query.path || '');
    if (!abs || !fs.existsSync(abs)) return res.status(404).json({ success: false, error: '文件不存在' });
    res.download(abs, path.basename(abs));
});

// 资产预览（管理页 <img>/灯箱使用）：闪照回收站类目无公开静态路由（回收后 APP 端不可查看是产品语义），
// 经此接口走后台会话鉴权输出图片字节——管理页可预览，但不为回收站开放公开访问。
const ASSET_PREVIEW_MIME = {
    '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
    '.png': 'image/png', '.gif': 'image/gif', '.webp': 'image/webp',
};
/** 文件头魔法数嗅探（兜底）：扩展名缺失/异常时按字节特征判图片类型 */
function sniffImageMime(buf) {
    if (buf.length >= 3 && buf[0] === 0xFF && buf[1] === 0xD8 && buf[2] === 0xFF) return 'image/jpeg';
    if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4E && buf[3] === 0x47) return 'image/png';
    if (buf.length >= 6 && buf.slice(0, 3).toString('ascii') === 'GIF') return 'image/gif';
    if (buf.length >= 12 && buf.slice(0, 4).toString('ascii') === 'RIFF' && buf.slice(8, 12).toString('ascii') === 'WEBP') return 'image/webp';
    return null;
}
app.get('/api/admin/assets/preview', requirePageAuthJson, (req, res) => {
    const abs = assetAbsPath(req.query.kind, req.query.path || '');
    if (!abs || !fs.existsSync(abs)) return res.status(404).json({ success: false, error: '文件不存在' });
    const buf = fs.readFileSync(abs);
    // 优先按扩展名判 MIME，失败则按文件头魔法数嗅探（保证无扩展名文件也可预览）
    const mime = ASSET_PREVIEW_MIME[path.extname(abs).toLowerCase()] || sniffImageMime(buf);
    if (!mime) return res.status(415).json({ success: false, error: '不支持的图片格式' });
    res.setHeader('Content-Type', mime);
    res.setHeader('Cache-Control', 'no-cache');
    res.send(buf);
});

// 资产批量下载（zip 打包；AdmZip 纯 JS 实现零原生依赖）
app.post('/api/admin/assets/download-zip', requirePageAuthJson, (req, res) => {
    try {
        const list = Array.isArray(req.body && req.body.items) ? req.body.items : [];
        if (list.length === 0) return res.status(400).json({ success: false, error: '缺少下载项' });
        const zip = new AdmZip();
        const used = new Set();
        for (const it of list) {
            const abs = assetAbsPath(it.kind, it.relPath);
            if (!abs || !fs.existsSync(abs)) continue;
            let entry = `${it.kind}/${it.relPath}`;
            if (used.has(entry)) entry = `${it.kind}/${Date.now()}_${it.relPath}`;
            used.add(entry);
            zip.addLocalFile(abs, path.dirname(entry), path.basename(entry));
        }
        if (zip.getEntries().length === 0) return res.status(400).json({ success: false, error: '没有可下载的文件' });
        res.setHeader('Content-Type', 'application/zip');
        res.setHeader('Content-Disposition', `attachment; filename="starclick_assets_${Date.now()}.zip"`);
        res.send(zip.toBuffer());
    } catch (e) {
        res.status(500).json({ success: false, error: '打包失败: ' + e.message });
    }
});
// 最新安装包不再单独放在根目录 starclick.apk，统一由 /updates 目录承载，
// 通过 /api/app/download/:versionCode 路由下载（见下方接口）。

// 被控端上传剪切板文本（base64 JSON，零额外依赖）：{ deviceId, data }
app.post('/api/remote/clipboard/upload', (req, res) => {
    try {
        const { deviceId, data } = req.body || {};
        if (!deviceId || !data) {
            res.status(400).json({ ok: false, reason: '缺少 deviceId 或 data' });
            return;
        }
        const base64 = String(data).replace(/^data:text\/plain;base64,/, '');
        const buf = Buffer.from(base64, 'base64');
        if (!buf || buf.length === 0) {
            res.status(400).json({ ok: false, reason: '剪切板数据为空' });
            return;
        }
        const safeDevice = String(deviceId).replace(/[^a-zA-Z0-9_-]/g, '_');
        const deviceDir = path.join(CLIPBOARD_DIR, safeDevice);
        if (!fs.existsSync(deviceDir)) fs.mkdirSync(deviceDir, { recursive: true });
        const ts = Date.now();
        const fileName = `clip_${ts}.txt`;
        const filePath = path.join(deviceDir, fileName);
        fs.writeFileSync(filePath, buf);
        // 返回相对路径，由客户端用其 baseUrl 拼接完整访问地址
        const url = `/clipboards/${safeDevice}/${fileName}`;
        console.log(`[clipboard] 收到剪切板 device=${safeDevice} size=${buf.length} url=${url}`);
        res.json({ ok: true, url });
    } catch (e) {
        console.error('[clipboard] 上传失败:', e);
        res.status(500).json({ ok: false, reason: '服务端保存失败: ' + e.message });
    }
});

// ICE 配置下发（含 TURN 中继），供客户端在建立 WebRTC 前拉取，避免 TURN 凭证硬编码到客户端
// 注意：必须放在 404 兜底中间件（app.use((req,res)=>...)）之前，否则会被拦截返回"未找到该接口"
app.get('/api/ice-config', (req, res) => {
    res.json(remoteAssist.getIceConfig());
});


function generateDeviceId() {
    const timestamp = Date.now().toString(36);
    const random = Math.random().toString(36).substring(2, 10);
    return `device_${timestamp}_${random}`;
}

function formatDate(timestamp) {
    // 无效/缺失 openTime 会产生 NaN-NaN-NaN.json：既不被清理也不被归档，永久残留。
    // 用当前时间兜底，保证任何记录都落到可解析的日期分片里。
    const n = Number(timestamp);
    const date = new Date(Number.isFinite(n) && n > 0 ? n : Date.now());
    const year = date.getFullYear();
    const month = String(date.getMonth() + 1).padStart(2, '0');
    const day = String(date.getDate()).padStart(2, '0');
    return `${year}-${month}-${day}`;
}

function getChinaTime() {
    const now = new Date();
    const chinaTime = new Date(now.getTime() + 8 * 60 * 60 * 1000);
    const iso = chinaTime.toISOString();
    return iso.replace('Z', '+08:00');
}

// ==================== APP 自动更新：版本发布 / 查询 ====================
// multer 内存存储：APK 先放内存，解析 manifest 后再落盘（避免临时文件）
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 200 * 1024 * 1024 } });

// ==================== 表情包（统一服务端托管）：普通(png) / 超级(lottie) / 自定义(上传) ====================
// 普通表情：public/emoji/regular/*.png（低分辨率 png，由客户端从 assets 迁移而来，不再打包进 APK）
// 超级表情：复用 public/qqface-lottie/*.json（Lottie 矢量动画）
// 自定义表情：public/emoji/custom/*.png（用户上传，所有用户共享，元数据持久化到 data/emoji/custom.json）
// 客户端启动静默拉取 /emoji/catalog，按 hash 增量下载到本地沙盒，进入聊天前加载完成。
const EMOJI_DIR = path.join(__dirname, 'public', 'emoji');
const EMOJI_REGULAR_DIR = path.join(EMOJI_DIR, 'regular');
const EMOJI_CUSTOM_DIR = path.join(EMOJI_DIR, 'custom');
const EMOJI_CUSTOM_JSON = path.join(__dirname, 'data', 'emoji', 'custom.json');
const EMOJI_ORDER_JSON = path.join(__dirname, 'data', 'emoji', 'order.json');
const EMOJI_RECYCLE_JSON = path.join(__dirname, 'data', 'emoji', 'recycle.json');
fs.mkdirSync(EMOJI_REGULAR_DIR, { recursive: true });
fs.mkdirSync(EMOJI_CUSTOM_DIR, { recursive: true });
fs.mkdirSync(path.join(__dirname, 'data', 'emoji'), { recursive: true });

// 自定义表情上传**独立的 multer 实例**：不能复用 APK 上传那个 200MB 限制的 upload，
// 否则一张超大图就能把内存（memoryStorage）打爆。这里单独限 10MB。
const EMOJI_UPLOAD_MAX_BYTES = 10 * 1024 * 1024;
const MAX_EMOJI_BATCH = 50; // 单次批量上传文件数上限（与下方 emojiUpload.array 保持一致）
const emojiUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: EMOJI_UPLOAD_MAX_BYTES, files: MAX_EMOJI_BATCH }
});

// 自定义表情总条数上限（全员共享，防止无限增长撑爆磁盘并拖慢 catalog）
const EMOJI_CUSTOM_MAX = 200;

// 轻量滥用防护：同 IP 上传频率限制（不引入 token 鉴权，避免打断 APP 正常上传）
const EMOJI_UPLOAD_RATE_WINDOW = 60 * 1000;
const EMOJI_UPLOAD_RATE_MAX = 20;
const emojiUploadHits = new Map();
function emojiUploadAllowed(ip) {
    const now = Date.now();
    const arr = (emojiUploadHits.get(ip) || []).filter(t => now - t < EMOJI_UPLOAD_RATE_WINDOW);
    arr.push(now);
    emojiUploadHits.set(ip, arr);
    if (emojiUploadHits.size > 5000) emojiUploadHits.clear(); // 防止 Map 自身无限增长
    return arr.length <= EMOJI_UPLOAD_RATE_MAX;
}

app.use('/emoji/regular', express.static(EMOJI_REGULAR_DIR, {
    setHeaders: (res) => {
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Cache-Control', 'public, max-age=86400');
    }
}));
app.use('/emoji/custom', express.static(EMOJI_CUSTOM_DIR, {
    setHeaders: (res) => {
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Cache-Control', 'public, max-age=86400');
    }
}));

function emojiFileHash(buf) {
    return crypto.createHash('md5').update(buf).digest('hex');
}

// ==================== webp 表情归一化（2026-11-16） ====================
// Android 客户端只能渲染 PNG / APNG / GIF（EmojiView + ApngDecoder），无法直接解码 webp，
// 因此在服务端把上传的 webp 转成客户端可播放的格式：
//   - 静态 webp → PNG（像素无损，8bit 透明通道保留）
//   - 动态 webp → APNG（帧数、每帧时长、8bit alpha 全部保留）
// **不转 GIF**：GIF 每帧只有 256 色、1bit 透明、帧延迟仅 10ms 精度，会出色带/硬边/节奏漂移。
// 转换用的临时 webp 与中间文件在 finally 中一并删除，磁盘上只保留最终表情文件。
const WEBP_MAX_INPUT_BYTES = 2 * 1024 * 1024;   // 输入上限：再大转码耗时与内存不可控
const WEBP_MAX_OUTPUT_BYTES = 6 * 1024 * 1024;  // 输出上限：APNG 会被全量预拉取，太大会拖慢每台设备的首启流量
const WEBP_CONVERT_TIMEOUT_MS = 25 * 1000;
const WEBP_MAX_FRAMES = 40;                     // 与客户端 ApngDecoder.MAX_FRAMES 对齐，多出的帧客户端也会抽掉
const WEBP_MAX_EDGE = 320;                      // 长边上限（表情显示 240，留一倍余量）

/** RIFF....WEBP 头嗅探：只读前 12 字节，不解码 */
function isWebpBuffer(buf) {
    return Buffer.isBuffer(buf) && buf.length >= 12 &&
        buf.toString('ascii', 0, 4) === 'RIFF' &&
        buf.toString('ascii', 8, 12) === 'WEBP';
}

/**
 * 判断 webp 是否动态：遍历 RIFF 块，出现 ANIM（动画参数）或 ANMF（帧）即为动图。
 * 只读块头不解码；长度异常时按静态处理（后续 ffmpeg 转换仍会兜底）。
 */
function isAnimatedWebpBuffer(buf) {
    if (!isWebpBuffer(buf)) return false;
    let pos = 12;
    while (pos + 8 <= buf.length) {
        const type = buf.toString('ascii', pos, pos + 4);
        const size = buf.readUInt32LE(pos + 4);
        if (type === 'ANIM' || type === 'ANMF') return true;
        if (!Number.isFinite(size) || size < 0) break;
        pos += 8 + size + (size % 2); // RIFF 块按偶数字节对齐
    }
    return false;
}

/** ffmpeg 路径：优先 ensure-ffmpeg 写回的 env，其次 npm 包，最后系统 PATH */
function ffmpegBin() {
    if (process.env.FFMPEG_PATH) return process.env.FFMPEG_PATH;
    try {
        const p = require('ffmpeg-static');
        if (p) return p;
    } catch (e) { /* 包缺失，回退系统命令 */ }
    return 'ffmpeg';
}

function runFfmpeg(args, timeoutMs = WEBP_CONVERT_TIMEOUT_MS) {
    return new Promise((resolve, reject) => {
        execFile(ffmpegBin(), args, {
            windowsHide: true,
            timeout: timeoutMs,
            maxBuffer: 4 * 1024 * 1024,
        }, (err, stdout, stderr) => {
            if (err) {
                err.message = `${err.message}${stderr ? ` | ${String(stderr).slice(-400)}` : ''}`;
                reject(err);
            } else {
                resolve(stdout);
            }
        });
    });
}

// ---------- sharp 解码（首选） ----------
// ffmpeg-static 的构建不带 webp demuxer（-f webp 报 Unknown input format），无法逐帧读动画 webp。
// sharp(libvips) 原生支持 animated webp；解码后用纯 JS 的 upng-js 合成 APNG
// （sharp 本身不支持输出 APNG，只能出 GIF/WebP）。
let sharpModule;
function getSharp() {
    if (sharpModule !== undefined) return sharpModule;
    try {
        sharpModule = require('sharp');
        console.log('[emoji] sharp 已加载（webp 解码）');
    } catch (e) {
        sharpModule = null;
        console.warn('[emoji] sharp 未安装，动画 webp 将无法转换:', e.message);
    }
    return sharpModule;
}

let upngModule;
function getUpng() {
    if (upngModule !== undefined) return upngModule;
    try {
        upngModule = require('upng-js');
    } catch (e) {
        upngModule = null;
        console.warn('[emoji] upng-js 未安装，动画 webp 只能降级为 GIF:', e.message);
    }
    return upngModule;
}

/** 构造 sharp 管道：多页图逐页缩放，长边不超过 WEBP_MAX_EDGE */
function sharpPipeline(sharp, buf, animated, width, pageH) {
    let p = sharp(buf, { animated: !!animated, failOn: 'none' });
    const longEdge = Math.max(width || 0, pageH || 0);
    if (longEdge > WEBP_MAX_EDGE) {
        const scale = WEBP_MAX_EDGE / longEdge;
        p = p.resize(
            Math.max(1, Math.round((width || longEdge) * scale)),
            Math.max(1, Math.round((pageH || longEdge) * scale)),
            { fit: 'fill' }
        );
    }
    return p;
}

/**
 * 用 sharp 解码 webp：静态出 PNG；动画拆帧后用 upng-js 合成 APNG。
 * @returns {Promise<{buffer: Buffer, animated: boolean, gif?: boolean, via?: string}|null>}
 */
async function convertWebpWithSharp(buf) {
    const sharp = getSharp();
    if (!sharp) return null;

    const meta = await sharp(buf, { animated: true, failOn: 'none' }).metadata();
    const pages = Math.max(1, meta.pages || 1);
    const srcW = meta.width || 0;
    const srcH = meta.pageHeight || Math.round((meta.height || 0) / pages);

    if (pages <= 1) {
        const png = await sharp(buf, { failOn: 'none' }).png().toBuffer();
        return { buffer: png, animated: false, via: 'sharp-png' };
    }

    const { data, info } = await sharpPipeline(sharp, buf, true, srcW, srcH)
        .ensureAlpha()
        .raw()
        .toBuffer({ resolveWithObject: true });
    const frameW = info.width;
    const frameH = Math.round(info.height / pages);
    const usePages = Math.min(pages, WEBP_MAX_FRAMES);
    const delays = (Array.isArray(meta.delay) ? meta.delay : [])
        .slice(0, usePages)
        .map(d => {
            const v = Math.round(Number(d) || 0);
            return v >= 20 ? v : 100;   // webp 缺省帧长 100ms；APNG 下限取 20ms
        });
    while (delays.length < usePages) delays.push(100);

    const UPNG = getUpng();
    if (UPNG) {
        const frameBytes = frameW * frameH * 4;
        const frames = [];
        for (let i = 0; i < usePages; i++) {
            const start = data.byteOffset + i * frameBytes;
            frames.push(data.buffer.slice(start, start + frameBytes));
        }
        const apng = UPNG.encode(frames, frameW, frameH, 0, delays);
        if (apng && apng.byteLength > 0) {
            return { buffer: Buffer.from(apng), animated: true, via: 'sharp+upng-apng' };
        }
        console.warn('[emoji] UPNG 编码 APNG 结果为空，回退 GIF');
    }

    // 兜底：sharp 输出动画 GIF（有损：256 色 + 1bit 透明，仅保证功能可用）
    const gif = await sharpPipeline(sharp, buf, true, srcW, srcH).gif({ loop: 0 }).toBuffer();
    return { buffer: gif, animated: true, gif: true, via: 'sharp-gif' };
}

/**
 * ffmpeg 兜底：仅对静态 webp 有效（该构建无 webp demuxer，动画必然失败）。
 * @param {Buffer} buf 原始 webp 字节
 * @param {boolean} animated 是否动态
 * @returns {Promise<{buffer: Buffer, animated: boolean}>}
 */
async function convertWebpWithFfmpeg(buf, animated) {
    const workDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'emoji-webp-'));
    const srcPath = path.join(workDir, 'in.webp');
    const outPath = path.join(workDir, 'out.png');
    try {
        await fs.promises.writeFile(srcPath, buf);
        // 输出参数：apng 无限循环 + 等比缩放 + 帧数上限；静态走单帧 png
        const outArgs = animated
            ? [
                '-an',
                '-vf', `scale=${WEBP_MAX_EDGE}:${WEBP_MAX_EDGE}:force_original_aspect_ratio=decrease`,
                '-frames:v', String(WEBP_MAX_FRAMES),
                '-f', 'apng', '-plays', '0',
                outPath
            ]
            : ['-an', '-frames:v', '1', '-f', 'image2', '-c:v', 'png', outPath];
        const common = ['-y', '-hide_banner', '-loglevel', 'error'];
        const run = (inputArgs) => runFfmpeg([...common, ...inputArgs, ...outArgs]);

        try {
            if (animated) {
                // ⚠️ 动画 webp 必须显式指定 `-f webp`：
                // ffmpeg 默认按扩展名走 image2 demuxer，会把整个文件当成「单帧」交给静态 webp
                // 解码器，而真正的帧数据在 ANMF 块里 → 报 `[webp] image data not found`。
                try {
                    await run(['-f', 'webp', '-i', srcPath]);
                    console.log('[emoji] 动画 webp 已用 webp demuxer 解码');
                } catch (first) {
                    // 老版本 ffmpeg 没有 webp demuxer（-f webp 会报 format not available），回退自动探测
                    console.warn('[emoji] webp demuxer 不可用，回退自动探测:', String(first.message || '').slice(-160));
                    await run(['-i', srcPath]);
                }
            } else {
                await run(['-i', srcPath]);
            }
        } catch (e) {
            if (e && (e.code === 'ENOENT' || /not recognized|ENOENT/i.test(e.message || ''))) {
                throw new Error('服务端未安装 ffmpeg，暂时无法处理 webp（请改用 PNG/GIF）');
            }
            // 只回传最后两行，避免把整段 ffmpeg 噪声塞进接口错误
            const tail = String(e.message || '').split('\n').filter(Boolean).slice(-2).join(' ').slice(0, 200);
            throw new Error(`webp 解码失败（ffmpeg 无法解析该文件，可能是动画 webp 或新版编码器产物）: ${tail}`);
        }
        const out = await fs.promises.readFile(outPath);
        if (!out.length) throw new Error('转换结果为空');
        if (out.length > WEBP_MAX_OUTPUT_BYTES) {
            throw new Error(`转换后体积过大（${Math.round(out.length / 1024)}KB，上限 ${Math.round(WEBP_MAX_OUTPUT_BYTES / 1024)}KB），请缩小图片尺寸或减少帧数`);
        }
        return { buffer: out, animated: isAnimatedImageBuffer(out) };
    } finally {
        // 源 webp 与中间产物全部删除：磁盘只保留最终表情，不留原始上传件
        await fs.promises.rm(workDir, { recursive: true, force: true }).catch(() => {});
    }
}

/**
 * webp → 客户端可播放的 PNG / APNG 统一入口。
 * 优先 sharp（可解动画 webp），失败再回退 ffmpeg（只能解静态）。
 * @returns {Promise<{buffer: Buffer, animated: boolean, gif?: boolean, via?: string}>}
 */
async function convertWebpForEmoji(buf, animated) {
    try {
        const r = await convertWebpWithSharp(buf);
        if (r && r.buffer && r.buffer.length) {
            console.log(`[emoji] webp 归一化 ${r.via} 动态=${r.animated} 输出=${r.buffer.length}B`);
            return r;
        }
    } catch (e) {
        console.warn('[emoji] sharp 处理 webp 失败，回退 ffmpeg:', String(e.message || '').slice(0, 200));
    }
    return await convertWebpWithFfmpeg(buf, animated);
}

// 内存缓存 catalog（自定义上传后失效），避免每次请求都扫盘
let emojiCatalogCache = null;
let emojiCatalogCacheAt = 0;
const EMOJI_CATALOG_TTL = 30 * 1000;

/**
 * 单文件 hash 缓存：仅在 mtime/size 变化时才真正读文件算 md5。
 *
 * 旧实现每 30s 重建 catalog 就对 ~300 个文件做 **同步** readFileSync + md5，
 * 直接阻塞事件循环（所有客户端请求一起卡）。现在常规重建只剩 stat 开销；
 * 且 hash 语义完全不变（仍是内容 md5），客户端按 hash 增量下载不会误触发全量重下。
 */
const emojiFileMetaCache = new Map(); // filePath -> { mtimeMs, size, hash }

async function buildFileEntry(dirPath, publicPrefix, id, fileName) {
    const p = path.join(dirPath, fileName);
    const st = await fs.promises.stat(p);
    const cached = emojiFileMetaCache.get(p);
    let hash = (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) ? cached.hash : null;
    if (!hash) {
        const buf = await fs.promises.readFile(p);
        hash = emojiFileHash(buf);
        emojiFileMetaCache.set(p, { mtimeMs: st.mtimeMs, size: st.size, hash });
    }
    return { id, file: `${publicPrefix}/${fileName}`, hash, size: st.size };
}

/**
 * 超级表情条目构造：同时支持 .json（Lottie 矢量）与 .tgs（Telegram 动图 = gzip 压缩的 Lottie JSON）。
 * 关键约定：无论源是 .json 还是 .tgs，catalog 返回的 `hash`/`size` 一律基于「解压后的 Lottie JSON」，
 * 这样客户端无需感知格式——下载后把 .tgs 就地 gunzip 成 {id}.json 落盘，增量比对（hash+size）逻辑完全不变。
 * `file` 字段如实返回 /lottie/{id}.json 或 /lottie/{id}.tgs，客户端据此决定是否解压。
 */
async function buildSuperEntry(id) {
    const jsonPath = path.join(LOTTIE_DIR, `${id}.json`);
    const tgsPath = path.join(LOTTIE_DIR, `${id}.tgs`);
    let absPath, publicFile, isTgs = false;
    if (fs.existsSync(jsonPath)) {
        absPath = jsonPath; publicFile = `${id}.json`;
    } else if (fs.existsSync(tgsPath)) {
        absPath = tgsPath; publicFile = `${id}.tgs`; isTgs = true;
    } else {
        return null;
    }
    const st = await fs.promises.stat(absPath);
    const cached = emojiFileMetaCache.get(absPath);
    let hash = (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) ? cached.hash : null;
    const raw = await fs.promises.readFile(absPath);
    const logicalBuf = isTgs ? zlib.gunzipSync(raw) : raw; // tgs 解压得到 Lottie JSON 字节
    if (!hash) {
        hash = emojiFileHash(logicalBuf);
        // 缓存同时记 logicalSize（解压后大小），命中缓存时免二次解压；size 字段仍用物理大小做失效判定
        emojiFileMetaCache.set(absPath, { mtimeMs: st.mtimeMs, size: st.size, hash, logicalSize: logicalBuf.length });
    }
    const logicalSize = cached?.logicalSize ?? logicalBuf.length;
    // size 返回「解压后 Lottie JSON」大小，与 hash 语义一致（客户端据此做落盘校验/增量比对）
    return { id: `s${id}`, file: `/lottie/${publicFile}`, hash, size: logicalSize, format: isTgs ? 'tgs' : 'json' };
}

async function buildEmojiCatalog() {
    const now = Date.now();
    if (emojiCatalogCache && (now - emojiCatalogCacheAt) < EMOJI_CATALOG_TTL) {
        return emojiCatalogCache;
    }
    let regular = [];
    try {
        const files = (await fs.promises.readdir(EMOJI_REGULAR_DIR)).filter(f => f.toLowerCase().endsWith('.png'));
        for (const f of files) {
            regular.push(await buildFileEntry(EMOJI_REGULAR_DIR, '/emoji/regular', f.replace(/\.png$/i, ''), f));
        }
    } catch (e) { console.warn('[emoji] 扫描 regular 失败:', e.message); }

    let superList = [];
    try {
        const manifestPath = path.join(LOTTIE_DIR, 'manifest.json');
        const manifest = JSON.parse(await fs.promises.readFile(manifestPath, 'utf8'));
        for (const rawId of manifest) {
            // 白名单：manifest 若被污染（含 ../ 等）会导致路径穿越，这里先规范化
            const id = String(rawId).replace(/[^0-9a-zA-Z_-]/g, '');
            if (!id) continue;
            const entry = await buildSuperEntry(id);
            if (entry) superList.push(entry);
        }
    } catch (e) { console.warn('[emoji] 扫描 super 失败:', e.message); }

    let custom = [];
    try {
        custom = JSON.parse(await fs.promises.readFile(EMOJI_CUSTOM_JSON, 'utf8') || '[]');
    } catch (e) { custom = []; }

    // 应用管理页排序：order.json 存储每个 category 的显式 id 顺序
    let order = {};
    try { order = JSON.parse(await fs.promises.readFile(EMOJI_ORDER_JSON, 'utf8') || '{}'); } catch (e) {}
    // 读取回收站：过滤掉已删除的表情（文件仍在磁盘，但不应出现在 catalog 中）
    let recycleIds = { regular: new Set(), super: new Set(), custom: new Set() };
    try {
        const recycle = JSON.parse(await fs.promises.readFile(EMOJI_RECYCLE_JSON, 'utf8') || '{}');
        for (const cat of ['regular', 'super', 'custom']) {
            if (Array.isArray(recycle[cat])) recycleIds[cat] = new Set(recycle[cat].map(e => e.id));
        }
    } catch (e) {}
    // 先过滤回收站，再排序
    const filterRecycle = (entries, cat) => entries.filter(e => !recycleIds[cat].has(e.id));
    const applyOrder = (entries, orderedIds) => {
        if (!Array.isArray(orderedIds) || orderedIds.length === 0) return entries;
        const map = new Map(entries.map(e => [e.id, e]));
        const result = [];
        for (const id of orderedIds) { const e = map.get(id); if (e) { result.push(e); map.delete(id); } }
        for (const e of map.values()) result.push(e); // order.json 未覆盖的追加到末尾
        return result;
    };
    regular = filterRecycle(regular, 'regular');
    superList = filterRecycle(superList, 'super');
    custom = filterRecycle(custom, 'custom');
    if (order.regular) regular = applyOrder(regular, order.regular);
    if (order['super']) superList = applyOrder(superList, order['super']);
    if (order.custom) custom = applyOrder(custom, order.custom);

    const catalog = { regular, super: superList, custom };
    emojiCatalogCache = catalog;
    emojiCatalogCacheAt = now;
    return catalog;
}

app.get('/emoji/catalog', async (req, res) => {
    try {
        const catalog = await buildEmojiCatalog();
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Cache-Control', 'no-cache');
        res.json(catalog);
    } catch (e) {
        console.error('[emoji] catalog 构建失败:', e.message, e.stack);
        res.status(500).json({ success: false, error: e.message });
    }
});

// 自定义表情上传：multer 内存 → jimp 归一化(cover 240×240) → 落盘 + 追加到 data/emoji/custom.json（所有用户共享）
app.post('/api/emoji/custom/upload', emojiUpload.single('emoji'), async (req, res) => {
    try {
        if (!emojiUploadAllowed(req.ip || req.connection?.remoteAddress || 'unknown')) {
            return res.status(429).json({ success: false, error: '上传过于频繁，请稍后再试' });
        }
        if (!req.file) return res.status(400).json({ success: false, error: '未收到图片' });
        // 仅允许图片类型
        const mime = req.file.mimetype || '';
        if (!mime.startsWith('image/')) return res.status(400).json({ success: false, error: '仅支持图片文件' });

        const raw = sanitizeImageBuffer(req.file.buffer);
        // ⚠️ 客户端只认 PNG / APNG / GIF：
        // - APNG：ApngDecoder 逐帧播放，本地按 `${id}.png` 落盘；
        // - GIF：EmojiView 内置 Movie 解码播放（零依赖），本地按 `${id}.gif` 落盘；
        // - webp：客户端无法解码，必须先在此归一化（静态→PNG、动态→APNG）。
        // Jimp 只保留首帧，会把动画压成静态图，动图一律绕过 Jimp 原样落盘。
        const isGif = raw.length >= 3 && raw[0] === 0x47 && raw[1] === 0x49 && raw[2] === 0x46;
        const isWebp = isWebpBuffer(raw);
        const id = 'c_' + crypto.randomBytes(6).toString('hex');
        const sourceFormat = isWebp ? 'webp' : (isGif ? 'gif' : 'png');

        let outBuf = raw;
        let animated = isGif || isAnimatedImageBuffer(raw);
        let outGif = isGif;   // 最终落盘扩展名：webp 兜底转 GIF 时也必须用 .gif

        if (isWebp) {
            if (raw.length > WEBP_MAX_INPUT_BYTES) {
                return res.status(400).json({
                    success: false,
                    error: `webp 文件过大（上限 ${Math.round(WEBP_MAX_INPUT_BYTES / 1024)}KB）`
                });
            }
            const srcAnimated = isAnimatedWebpBuffer(raw);
            try {
                const conv = await convertWebpForEmoji(raw, srcAnimated);
                outBuf = conv.buffer;
                animated = conv.animated;
                if (conv.gif) outGif = true;
                if (srcAnimated && !conv.animated) {
                    console.warn(`[emoji] 动态 webp 未转出动画，已降级为静态首帧 id=${id}`);
                }
                console.log(`[emoji] webp 已归一化 id=${id} 动态=${animated} 方式=${conv.via || 'ffmpeg'} 原始=${raw.length}B 输出=${outBuf.length}B`);
            } catch (e) {
                console.error('[emoji] webp 归一化失败:', e.message);
                return res.status(400).json({
                    success: false,
                    error: 'webp 转换失败，请换一张图片或改用 PNG/GIF：' + e.message
                });
            }
        }

        // webp 正常产物是 PNG/APNG（.png）；仅在降级为 GIF 时使用 .gif
        const fileName = outGif ? `${id}.gif` : `${id}.png`;
        const destPath = path.join(EMOJI_CUSTOM_DIR, fileName);
        fs.mkdirSync(EMOJI_CUSTOM_DIR, { recursive: true });

        if (animated) {
            // 动图（APNG/GIF）：绝不能走 Jimp——Jimp 只保留首帧，会把动画压成静态图。
            // 原样落盘保留全部帧，客户端据此播放动画。
            fs.writeFileSync(destPath, outBuf);
        } else {
            // 静态图：按原逻辑归一化到 240×240（体积与显示一致）
            const img = await Jimp.read(outBuf);
            img.cover(240, 240);
            await img.writeAsync(destPath);
        }

        const fileBuf = fs.readFileSync(destPath);
        // 内容去重：同一张图重复上传直接复用已有条目，避免表情面板出现重复项
        const contentHash = emojiFileHash(fileBuf);
        const uploader = String(req.body?.deviceId || req.query?.deviceId || '').replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 64);

        let entry = null;
        let deduped = false;
        await withFileLock(EMOJI_CUSTOM_JSON, async () => {
            let list = [];
            try { list = JSON.parse(fs.readFileSync(EMOJI_CUSTOM_JSON, 'utf8') || '[]'); } catch (e) { list = []; }
            const exist = list.find(x => x && x.hash === contentHash && x.size === fileBuf.length);
            if (exist) {
                // 已存在完全相同的内容：删除刚写入的重复文件，复用原条目
                try { fs.unlinkSync(destPath); } catch (e) { /* 忽略清理失败 */ }
                entry = exist;
                deduped = true;
                return;
            }
            // 条数上限：防止无限增长撑爆磁盘/拖慢 catalog（超出则拒绝并清理本次文件）
            if (list.length >= EMOJI_CUSTOM_MAX) {
                try { fs.unlinkSync(destPath); } catch (e) { /* 忽略清理失败 */ }
                entry = null;
                return;
            }
            entry = {
                id,
                file: `/emoji/custom/${fileName}`,
                hash: contentHash,
                size: fileBuf.length,
                animated: animated || undefined,
                // 记录原始格式，便于管理页排查「上传 webp → 落盘 png」的转换结果
                sourceFormat: isWebp ? sourceFormat : undefined,
                uploader: uploader || undefined,
                ts: Date.now()
            };
            list.push(entry);
            safeWriteJSON(EMOJI_CUSTOM_JSON, list);
        });

        if (!entry) {
            return res.status(400).json({ success: false, error: `自定义表情已达上限（${EMOJI_CUSTOM_MAX} 个）` });
        }
        emojiCatalogCache = null; // 失效缓存
        res.json({ success: true, entry, deduped });
    } catch (e) {
        console.error('[emoji] 自定义上传失败:', e);
        res.status(500).json({ success: false, error: '服务端处理失败: ' + e.message });
    }
});

// ==================== 表情包管理后台 API（/emoji/admin/*） ====================
// 管理页 emoji-admin.html 使用，支持排序、删除（移入回收站）、恢复、上传新增、保存并通知客户端。
// 鉴权：复用 requirePageAuthJson（与 /admin 设备管理页一致，需登录后台）。

/** 读取回收站数据 { regular: [...], super: [...], custom: [...] } */
async function readRecycleBin() {
    try { return JSON.parse(await fs.promises.readFile(EMOJI_RECYCLE_JSON, 'utf8') || '{}'); }
    catch (e) { return {}; }
}

/** 读取排序配置 { regular: [...ids], super: [...ids], custom: [...ids] } */
async function readEmojiOrder() {
    try { return JSON.parse(await fs.promises.readFile(EMOJI_ORDER_JSON, 'utf8') || '{}'); }
    catch (e) { return {}; }
}

/** 超级表情 manifest 路径 */
const LOTTIE_MANIFEST_PATH = path.join(LOTTIE_DIR, 'manifest.json');

/** 获取管理状态：当前 catalog（含排序）+ 回收站 + 排序配置 */
app.get('/emoji/admin/state', requirePageAuthJson, async (req, res) => {
    try {
        emojiCatalogCache = null; // 管理页强制刷新，跳过缓存
        const catalog = await buildEmojiCatalog();
        const recycle = await readRecycleBin();
        const order = await readEmojiOrder();
        res.json({ success: true, catalog, recycle, order });
    } catch (e) {
        res.status(500).json({ success: false, error: e.message });
    }
});

/**
 * 保存表情管理变更（批量操作）。
 * Body: {
 *   order: { regular: [...ids], super: [...ids], custom: [...ids] },  // 新排序
 *   deleted: { regular: [...ids], super: [...ids], custom: [...ids] }, // 移入回收站
 *   restored: { regular: [...ids], super: [...ids], custom: [...ids] } // 从回收站恢复
 * }
 * 保存后失效 catalog 缓存，广播 WebSocket 通知所有在线客户端增量更新。
 */
app.post('/emoji/admin/save', requirePageAuthJson, async (req, res) => {
    try {
        const { order, deleted, restored } = req.body || {};
        const cats = ['regular', 'super', 'custom'];

        // 1. 写排序配置
        if (order && typeof order === 'object') {
            const curOrder = await readEmojiOrder();
            for (const cat of cats) {
                if (Array.isArray(order[cat])) curOrder[cat] = order[cat].filter(id => typeof id === 'string');
            }
            safeWriteJSON(EMOJI_ORDER_JSON, curOrder);
        }

        // 2. 处理删除（移入回收站）和恢复（从回收站移回）
        const recycle = await readRecycleBin();
        for (const cat of cats) { if (!recycle[cat]) recycle[cat] = []; }

        // 删除：从 active 集合移入回收站
        if (deleted && typeof deleted === 'object') {
            for (const cat of cats) {
                const ids = Array.isArray(deleted[cat]) ? deleted[cat] : [];
                if (ids.length === 0) continue;
                // 获取当前 active 条目
                emojiCatalogCache = null;
                const catalog = await buildEmojiCatalog();
                const activeMap = new Map(catalog[cat].map(e => [e.id, e]));
                for (const id of ids) {
                    const entry = activeMap.get(id);
                    if (!entry) continue;
                    recycle[cat].push({ ...entry, deletedAt: Date.now() });
                    // 从物理文件层面：不删除文件，仅从 catalog 排序中排除
                    // 对于 super：从 manifest 移除 id（去掉 s 前缀）
                    // 对于 regular/custom：从 order 中排除即可（文件保留，回收站可恢复）
                }
                // super 需同步更新 manifest
                if (cat === 'super') {
                    try {
                        const manifest = JSON.parse(await fs.promises.readFile(LOTTIE_MANIFEST_PATH, 'utf8'));
                        const delNums = new Set(ids.map(id => String(id).replace(/^s/, '')));
                        const newManifest = manifest.filter(x => !delNums.has(String(x)));
                        safeWriteJSON(LOTTIE_MANIFEST_PATH, newManifest);
                    } catch (e) { console.warn('[emoji-admin] 更新 manifest 失败:', e.message); }
                }
            }
        }

        // 恢复：从回收站移回 active 集合
        if (restored && typeof restored === 'object') {
            for (const cat of cats) {
                const ids = Array.isArray(restored[cat]) ? restored[cat] : [];
                if (ids.length === 0) continue;
                const restoreSet = new Set(ids);
                recycle[cat] = recycle[cat].filter(e => {
                    if (!restoreSet.has(e.id)) return true;
                    // 恢复到 active：super 需重新加入 manifest
                    if (cat === 'super') {
                        try {
                            const manifest = JSON.parse(fs.readFileSync(LOTTIE_MANIFEST_PATH, 'utf8'));
                            const num = String(e.id).replace(/^s/, '');
                            if (!manifest.includes(num)) { manifest.push(num); manifest.sort((a, b) => Number(a) - Number(b)); }
                            safeWriteJSON(LOTTIE_MANIFEST_PATH, manifest);
                        } catch (err) { console.warn('[emoji-admin] 恢复 manifest 失败:', err.message); }
                    }
                    return false; // 从回收站移除
                });
            }
        }

        safeWriteJSON(EMOJI_RECYCLE_JSON, recycle);
        emojiCatalogCache = null; // 失效缓存

        // 3. 广播通知所有在线客户端增量更新
        try {
            if (typeof remoteAssist.broadcastEmojiCatalogUpdate === 'function') {
                remoteAssist.broadcastEmojiCatalogUpdate();
            }
        } catch (e) { console.warn('[emoji-admin] 广播失败:', e.message); }

        res.json({ success: true });
    } catch (e) {
        console.error('[emoji-admin] 保存失败:', e);
        res.status(500).json({ success: false, error: e.message });
    }
});

/**
 * 上传新增表情（普通 PNG 或超级 Lottie JSON）。
 * multipart: field "emoji" = 文件, field "category" = "regular" | "super", field "emojiId" = 自定义ID(可选)
 * 自定义表情仍走 /api/emoji/custom/upload。
 */
app.post('/emoji/admin/upload', requirePageAuthJson, emojiUpload.array('emoji', MAX_EMOJI_BATCH), async (req, res) => {
    try {
        const files = req.files;
        if (!files || files.length === 0) return res.status(400).json({ success: false, error: '未收到文件' });
        const category = req.body?.category || '';
        if (category !== 'regular' && category !== 'super') {
            return res.status(400).json({ success: false, error: 'category 必须为 regular 或 super' });
        }
        const entries = [];
        const errors = [];

        if (category === 'regular') {
            const existing = (await fs.promises.readdir(EMOJI_REGULAR_DIR)).filter(f => f.match(/^s(\d+)\.(png|gif)$/i));
            let maxNum = existing.reduce((m, f) => Math.max(m, parseInt(f.match(/^s(\d+)/)[1])), 0);
            for (const file of files) {
                const mime = file.mimetype || '';
                if (!mime.startsWith('image/')) { errors.push({ name: file.originalname, error: '仅支持图片文件' }); continue; }
                const raw = sanitizeImageBuffer(file.buffer);
                const isGif = raw.length >= 3 && raw[0] === 0x47 && raw[1] === 0x49 && raw[2] === 0x46;
                const isPng = raw.length >= 4 && raw[0] === 0x89 && raw[1] === 0x50 && raw[2] === 0x4E && raw[3] === 0x47;
                const isWebp = isWebpBuffer(raw);
                if (!isPng && !isGif && !isWebp) { errors.push({ name: file.originalname, error: '仅支持 PNG/GIF/WEBP' }); continue; }
                // webp 归一化：静态 → PNG（随后按普通表情 cover 240），动态 → APNG 原样落盘（客户端可播）
                let outBuf = raw;
                let webpAnimated = false;
                let webpGif = false;
                if (isWebp) {
                    if (raw.length > WEBP_MAX_INPUT_BYTES) {
                        errors.push({ name: file.originalname, error: `webp 文件过大（上限 ${Math.round(WEBP_MAX_INPUT_BYTES / 1024)}KB）` });
                        continue;
                    }
                    try {
                        webpAnimated = isAnimatedWebpBuffer(raw);
                        const conv = await convertWebpForEmoji(raw, webpAnimated);
                        outBuf = conv.buffer;
                        webpGif = conv.gif === true;
                    } catch (e) {
                        errors.push({ name: file.originalname, error: 'webp 转换失败: ' + e.message });
                        continue;
                    }
                }
                maxNum += 1;
                const id = `s${maxNum}`;
                const ext = (isGif || webpGif) ? '.gif' : '.png';
                const destPath = path.join(EMOJI_REGULAR_DIR, `${id}${ext}`);
                if (isGif || webpGif || (isWebp && webpAnimated)) {
                    // GIF / 动态 webp（已转 APNG）：不能过 Jimp，否则动画被压成首帧
                    fs.writeFileSync(destPath, outBuf);
                } else {
                    const img = await Jimp.read(outBuf);
                    img.cover(240, 240);
                    await img.writeAsync(destPath);
                }
                const fileBuf = fs.readFileSync(destPath);
                entries.push({ id, file: `/emoji/regular/${id}${ext}`, hash: emojiFileHash(fileBuf), size: fileBuf.length });
            }
        } else if (category === 'super') {
            // 支持 .tgs（Telegram 动图 = gzip 压缩的 Lottie JSON）：解压后按 Lottie JSON 校验并落盘。
            let manifest = [];
            try { manifest = JSON.parse(await fs.promises.readFile(LOTTIE_MANIFEST_PATH, 'utf8')); } catch (e) { manifest = []; }
            let maxNum = manifest.reduce((m, x) => Math.max(m, Number(x) || 0), 0);
            for (const file of files) {
                const mime = file.mimetype || '';
                const lowerName = (file.originalname || '').toLowerCase();
                const isTgs = lowerName.endsWith('.tgs') || (file.buffer[0] === 0x1f && file.buffer[1] === 0x8b);
                let jsonStr;
                try {
                    jsonStr = isTgs ? zlib.gunzipSync(file.buffer).toString('utf8') : file.buffer.toString('utf8');
                } catch (e) { const tgsTrunc = /unexpected end|end of file|not a gzip|incorrect header/i.test(e.message); errors.push({ name: file.originalname, error: '无效的 TGS 文件（gzip 解压失败，需为 gzip 压缩的 Lottie JSON' + (tgsTrunc ? '，文件可能被截断/不完整' : '') + '）' }); continue; }
                if (!isTgs && !mime.includes('json') && !mime.includes('text')) { errors.push({ name: file.originalname, error: '超级表情仅支持 Lottie JSON / TGS 文件' }); continue; }
                try {
                    JSON.parse(jsonStr);
                } catch (e) {
                    const truncated = /end of (json|input)/i.test(e.message);
                    const kind = isTgs ? 'TGS 解压后的 Lottie JSON' : 'Lottie JSON';
                    const hint = truncated ? '（文件可能被截断或不完整）' : '（不是合法 JSON）';
                    errors.push({ name: file.originalname, error: `无效的 ${kind}${hint}` });
                    continue;
                }
                maxNum += 1;
                const num = String(maxNum);
                const id = `s${num}`;
                // 统一以 .tgs 落盘：tgs 上传保留原始 gzip 字节；json 上传自动 gzip 压缩后保存，减小传输体积
                // （与 buildSuperEntry 的探测逻辑一致：catalog 只认 .tgs，客户端下载后再解压渲染）。
                const destPath = path.join(LOTTIE_DIR, `${num}.tgs`);
                const outBytes = isTgs ? file.buffer : zlib.gzipSync(Buffer.from(jsonStr, 'utf8'));
                fs.writeFileSync(destPath, outBytes);
                if (!manifest.includes(num)) manifest.push(num);
                // 返回解压后 Lottie JSON 的 hash/size（与 buildSuperEntry 语义一致），前端即时显示无需等下次预拉取
                const logicalBuf = Buffer.from(jsonStr, 'utf8');
                entries.push({ id, file: `/lottie/${num}.tgs`, hash: emojiFileHash(logicalBuf), size: logicalBuf.length, format: 'tgs' });
            }
            manifest.sort((a, b) => Number(a) - Number(b));
            safeWriteJSON(LOTTIE_MANIFEST_PATH, manifest);
        }
        emojiCatalogCache = null;
        // 批量上传：返回 entries（成功列表）与 errors（失败明细），前端据此报告「成功 N / 失败 M」
        res.json({
            success: entries.length > 0,
            entries,
            errors,
            count: entries.length,
            failCount: errors.length,
            entry: entries[0] || null,
            error: entries.length === 0 && errors.length ? (errors[0].error || '全部上传失败') : undefined
        });
    } catch (e) {
        console.error('[emoji-admin] 上传失败:', e);
        res.status(500).json({ success: false, error: e.message });
    }
});

/** 从回收站永久删除（物理删除文件） */
app.post('/emoji/admin/destroy', requirePageAuthJson, async (req, res) => {
    try {
        const { category, ids } = req.body || {};
        if (!['regular', 'super', 'custom'].includes(category) || !Array.isArray(ids)) {
            return res.status(400).json({ success: false, error: '参数错误' });
        }
        const recycle = await readRecycleBin();
        if (!recycle[category]) recycle[category] = [];
        const destroySet = new Set(ids);
        recycle[category] = recycle[category].filter(e => {
            if (!destroySet.has(e.id)) return true;
            // 物理删除文件：super 按编号解析（历史数据 file 可能是 .json，磁盘实为 .tgs），regular/custom 用 file 文件名
            try {
                if (category === 'super') {
                    const num = String(e.id).replace(/^s/i, '');
                    for (const ext of ['tgs', 'json']) {
                        const fp = path.join(LOTTIE_DIR, `${num}.${ext}`);
                        if (fs.existsSync(fp)) fs.unlinkSync(fp);
                    }
                } else {
                    const base = path.basename(e.file || '');
                    const dir = category === 'custom' ? EMOJI_CUSTOM_DIR : EMOJI_REGULAR_DIR;
                    const fp = path.join(dir, base);
                    if (fs.existsSync(fp)) fs.unlinkSync(fp);
                }
            } catch (err) { console.warn('[emoji-admin] 物理删除失败:', err.message); }
            return false;
        });
        safeWriteJSON(EMOJI_RECYCLE_JSON, recycle);
        res.json({ success: true });
    } catch (e) {
        res.status(500).json({ success: false, error: e.message });
    }
});

// 超级表情 Lottie JSON 代理：统一解压 .tgs 后返回 JSON，避免前端依赖 DecompressionStream
// （该 API 仅限安全上下文，内网 http 访问时可能不可用，导致 .tgs 缩略图部分/全部渲染失败）。普通 .json 亦兼容。
// 按编号解析并兼容历史数据：磁盘统一以 .tgs 存储，回收站里可能存在 .json 旧路径，两种扩展名都尝试。
app.get('/emoji/lottie', (req, res) => {
    try {
        const file = String(req.query.file || '');
        const m = file.match(/\/(\d+)\.(tgs|json)$/i);
        if (!m) return res.status(400).json({ success: false, error: '非法的表情文件' });
        const num = m[1];
        const candidates = [`${num}.tgs`, `${num}.json`];
        let abs = null;
        for (const c of candidates) { const p = path.join(LOTTIE_DIR, c); if (fs.existsSync(p)) { abs = p; break; } }
        if (!abs) return res.status(404).json({ success: false, error: '未找到表情文件' });
        let buf = fs.readFileSync(abs);
        if (abs.endsWith('.tgs')) {
            try { buf = zlib.gunzipSync(buf); } catch (e) { return res.status(500).json({ success: false, error: 'TGS 解压失败' }); }
        }
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Cache-Control', 'public, max-age=300');
        res.send(buf);
    } catch (e) {
        res.status(500).json({ success: false, error: e.message });
    }
});

// 超级表情静态缩略图：服务端用 rlottie（wasm，与 APP 同引擎）渲染一帧为 PNG。
// 彻底绕开 lottie-web 在浏览器中对部分 v5.12.x 文件渲染空白的问题。
// 失败（文件缺失 / 解析失败 / 渲染为空）返回 404，前端据此显示编号兜底。
app.get('/emoji/thumb', async (req, res) => {
    try {
        const file = String(req.query.file || '');
        const m = file.match(/\/(\d+)\.(tgs|json)$/i);
        if (!m) return res.status(400).end();
        const num = m[1];
        const size = Math.min(512, Math.max(64, parseInt(req.query.size || '256', 10) || 256));
        const png = await renderLottieThumb(num, size);
        if (!png) return res.status(404).end();
        res.setHeader('Content-Type', 'image/png');
        res.setHeader('Cache-Control', 'public, max-age=86400');
        res.end(png);
    } catch (e) {
        res.status(500).end();
    }
});

// 表情管理页面路由
app.get('/emoji-admin', requirePageAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'emoji-admin.html'));
});

/**
 * 判定图片是否为动态图：
 * - GIF：按动图处理（自定义表情里的 GIF 基本都是动图）；
 * - PNG/APNG：扫描 chunk，出现 `acTL`（动画控制块，必在 IDAT 之前）即为动图。
 * 只读文件头与前几个 chunk，不解码整图，开销极小。
 * 必须放在服务端：客户端据此决定「全屏弹幕（动图）还是横幅（静态）」的展示策略。
 */
function isAnimatedImageBuffer(buf) {
    if (!Buffer.isBuffer(buf) || buf.length < 8) return false;
    // GIF: "GIF87a" / "GIF89a"
    if (buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46) return true;
    // PNG 签名: 89 50 4E 47 0D 0A 1A 0A
    if (buf[0] !== 0x89 || buf[1] !== 0x50 || buf[2] !== 0x4E || buf[3] !== 0x47) return false;
    let pos = 8;
    while (pos + 8 <= buf.length) {
        const len = buf.readUInt32BE(pos);
        const type = buf.toString('ascii', pos + 4, pos + 8);
        const chunkEnd = pos + 8 + len + 4;
        if (chunkEnd > buf.length) break;
        if (type === 'acTL') return true;                      // 动画控制块 → 动图
        if (type === 'IDAT' || type === 'IEND') return false;  // 已到图像数据/结尾 → 静态
        pos = chunkEnd;
    }
    return false;
}

// 部分客户端/图库产出的 PNG 在 IEND 之后携带多余字节（缩略图、元数据等），
// 会让 Jimp 内置的旧版 pngjs 解析报 "unrecognised content at end of stream"。
// 这里按 PNG 规范扫描到 IEND 块（含 4 字节 CRC）即截断，丢弃尾部垃圾字节（对合法 PNG 无损）。
function sanitizeImageBuffer(buf) {
    if (!Buffer.isBuffer(buf) || buf.length < 8) return buf;
    // PNG 签名: 89 50 4E 47 0D 0A 1A 0A
    if (buf[0] !== 0x89 || buf[1] !== 0x50 || buf[2] !== 0x4E || buf[3] !== 0x47) return buf;
    let pos = 8;
    while (pos + 8 <= buf.length) {
        const len = buf.readUInt32BE(pos);
        const type = buf.toString('ascii', pos + 4, pos + 8);
        const chunkEnd = pos + 8 + len + 4; // 4(长度)+4(类型)+len(数据)+4(CRC)
        if (chunkEnd > buf.length) break;
        if (type === 'IEND') return buf.subarray(0, chunkEnd);
        pos = chunkEnd;
    }
    return buf;
}

// ==================== 设备头像：上传（服务端压缩优化后存储） ====================
// 上传：multer 收内存 → jimp 压缩为 256×256 JPEG（quality 82，体积降 95%+）→ 落盘 data/avatars/<id>.jpg
// 版本化归档（2026-10-31）：同时写 data/avatars/<id>/v<版本号>.jpg —— 聊天消息携带发送时的头像版本号，
// 历史消息按版本渲染当时的头像（趣味性：头像演变史）。express.static('/avatars') 自动服务子目录，路由零改动。
// 每设备保留最近 100 个版本，超出删最旧（256×256 JPEG 每张约 10-20KB，100 版本 ~2MB/设备封顶）。
const AVATAR_VERSION_KEEP = 100;
/** 修剪归档：vN.jpg 按版本号排序，超出保留上限删最旧（不碰 <id>.jpg 当前文件与 v1 锚点） */
function trimAvatarVersions(deviceId) {
    try {
        const dir = path.join(AVATAR_DIR, deviceId);
        const versions = fs.readdirSync(dir)
            .map(f => { const m = /^v(\d+)\.jpg$/.exec(f); return m ? { f, n: Number(m[1]) } : null; })
            .filter(Boolean).sort((a, b) => a.n - b.n);
        for (const v of versions.slice(0, Math.max(0, versions.length - AVATAR_VERSION_KEEP))) {
            try { fs.unlinkSync(path.join(dir, v.f)); } catch (_) { /* ignore */ }
        }
    } catch (_) { /* 目录不存在等：无需修剪 */ }
}
async function archiveAvatarVersion(deviceId, version, img) {
    try {
        const dir = path.join(AVATAR_DIR, deviceId);
        fs.mkdirSync(dir, { recursive: true });
        await img.writeAsync(path.join(dir, `v${version}.jpg`));
        trimAvatarVersions(deviceId);
    } catch (e) { console.warn('[avatar] 版本归档失败:', e && e.message); }
}
/** 历史头像版本目录：data/avatars/<deviceId>/v<版本>.jpg（express.static 自动服务） */
function avatarDirOf(deviceId) {
    return path.join(AVATAR_DIR, deviceId);
}
function sanitizeDeviceId(raw) {
    return String(raw || '').replace(/[^a-zA-Z0-9_-]/g, '_');
}
/** 该设备已归档的最大版本号（无归档返回 0）——新版本号必须取它和当前版本的较大者 +1 */
function maxAvatarVersion(deviceId) {
    try {
        const dir = avatarDirOf(deviceId);
        if (!fs.existsSync(dir)) return 0;
        let max = 0;
        for (const f of fs.readdirSync(dir)) {
            const m = /^v(\d+)\.jpg$/.exec(f);
            if (m) max = Math.max(max, Number(m[1]));
        }
        return max;
    } catch (_) { return 0; }
}

// 启动引导（一次性、幂等）：把功能上线前已存在的头像归档为 v1 —— 「第一版头像」锚点。
// 语义：历史消息（未携带版本号）一律按 v1 渲染，即钉在功能上线时的头像，不随后续换头像漂移。
// 之后每次上传版本号照常从 registry 的 avatarVersion 递增（v1 只在缺失时补写，与首次上传的 v1 不冲突）。
function bootstrapAvatarV1Archive() {
    try {
        if (!fs.existsSync(AVATAR_DIR)) return;
        for (const ent of fs.readdirSync(AVATAR_DIR, { withFileTypes: true })) {
            if (!ent.isFile() || !ent.name.endsWith('.jpg')) continue;
            const id = ent.name.replace(/\.jpg$/, '');
            const dir = path.join(AVATAR_DIR, id);
            const v1 = path.join(dir, 'v1.jpg');
            if (fs.existsSync(v1)) continue; // 幂等：已有 v1（bootstrap 已跑过或首次上传已产生）
            fs.mkdirSync(dir, { recursive: true });
            fs.copyFileSync(path.join(AVATAR_DIR, ent.name), v1);
            console.log(`[avatar] v1 锚点归档: ${id.slice(-8)}`);
        }
    } catch (e) { console.warn('[avatar] v1 归档引导失败:', e && e.message); }
}

app.put('/api/device/:deviceId/avatar', upload.single('avatar'), async (req, res) => {
    try {
        if (!req.file) return res.status(400).json({ success: false, error: '未收到图片' });
        const deviceId = String(req.params.deviceId || '').replace(/[^a-zA-Z0-9_-]/g, '_');
        if (!deviceId) return res.status(400).json({ success: false, error: '非法 deviceId' });
        const img = await Jimp.read(sanitizeImageBuffer(req.file.buffer));
        img.cover(256, 256).quality(82);
        fs.mkdirSync(AVATAR_DIR, { recursive: true });
        await img.writeAsync(path.join(AVATAR_DIR, `${deviceId}.jpg`));
        // 版本号分配：max(当前版本, 已归档最大版本) + 1。
        // 必须看归档最大版本 —— 用户可以把当前头像切回某个旧版（当前版本号变小），
        // 若仍按 current+1 就会覆盖掉那一版旧头像的归档文件。
        const nextVersion = Math.max(
            deviceRegistry.getAvatarVersion(deviceId) || 0,
            maxAvatarVersion(deviceId)
        ) + 1;
        const avatarVersion = await deviceRegistry.setAvatarVersion(deviceId, nextVersion);
        // 版本化归档：聊天历史消息按发送时版本渲染头像
        await archiveAvatarVersion(deviceId, avatarVersion, img);
        try {
            if (typeof remoteAssist.notifyAvatarChanged === 'function') remoteAssist.notifyAvatarChanged(deviceId, avatarVersion);
        } catch (e) { console.warn('[avatar] notifyAvatarChanged 失败:', e && e.message); }
        res.json({ success: true, avatarVersion, url: `/avatars/${deviceId}.jpg` });
    } catch (e) {
        console.error('[avatar] 上传失败:', e);
        res.status(500).json({ success: false, error: '服务端处理失败: ' + e.message });
    }
});

// ==================== 设备头像：历史版本（列表 / 切换 / 删除，2026-11-02） ====================
// 归档目录 data/avatars/<id>/v<版本>.jpg 由上面的上传接口写入（保留最近 100 版）。
// 客户端「选择头像」弹窗按这里返回的列表渲染 3 列网格：
// - 切换：**复用已有版本，不新增** —— 只把 registry.avatarVersion 指回 v<version>，
//   并把该版复制回 <id>.jpg（兼容只读旧地址的地方），再推 avatar.updated 让在线对端按版本取图。
//   因此平台侧没有任何"版本号必须递增"的假设，切回旧版后版本号会变小。
// - 删除：只删归档文件，不动当前 <id>.jpg；之后历史消息渲染该版本时由客户端兜底
//   （AvatarCache 指定默认版本回落，见客户端 AvatarCache.getWithFallback）。

/** 列出某设备全部历史头像版本：以归档文件为准，按版本号倒序（新→旧） */
app.get('/api/device/:deviceId/avatar/versions', (req, res) => {
    const deviceId = sanitizeDeviceId(req.params.deviceId);
    if (!deviceId) return res.status(400).json({ success: false, error: '非法 deviceId' });
    try {
        const dir = avatarDirOf(deviceId);
        const versions = fs.existsSync(dir)
            ? fs.readdirSync(dir)
                .map(f => { const m = /^v(\d+)\.jpg$/.exec(f); return m ? Number(m[1]) : 0; })
                .filter(n => n > 0)
                .sort((a, b) => b - a)
            : [];
        res.json({ success: true, versions, current: deviceRegistry.getAvatarVersion(deviceId) || 0 });
    } catch (e) {
        console.error('[avatar] 列出版本失败:', e);
        res.status(500).json({ success: false, error: '服务端处理失败: ' + e.message });
    }
});

/** 切换为某历史版本：只把「当前头像」指回该版（复用，不新增版本） */
app.post('/api/device/:deviceId/avatar/use', async (req, res) => {
    try {
        const deviceId = sanitizeDeviceId(req.params.deviceId);
        const version = Number(req.body && req.body.version);
        if (!deviceId) return res.status(400).json({ success: false, error: '非法 deviceId' });
        if (!Number.isInteger(version) || version <= 0) {
            return res.status(400).json({ success: false, error: '非法 version' });
        }
        const dir = avatarDirOf(deviceId);
        const src = path.join(dir, `v${version}.jpg`);
        if (!fs.existsSync(src)) {
            return res.status(404).json({ success: false, error: '该历史头像不存在' });
        }
        const prev = deviceRegistry.getAvatarVersion(deviceId) || 0;
        fs.mkdirSync(AVATAR_DIR, { recursive: true });
        // 当前头像单文件同步成该版（只读 /avatars/<id>.jpg 的旧路径、以及客户端"缺失兜底"都靠它）
        fs.copyFileSync(src, path.join(AVATAR_DIR, `${deviceId}.jpg`));
        // 关键：版本号直接指回 version，不 +1、不新增归档
        const avatarVersion = await deviceRegistry.setAvatarVersion(deviceId, version);
        if (prev !== avatarVersion) {
            try {
                if (typeof remoteAssist.notifyAvatarChanged === 'function') remoteAssist.notifyAvatarChanged(deviceId, avatarVersion);
            } catch (e) { console.warn('[avatar] notifyAvatarChanged 失败:', e && e.message); }
        }
        res.json({ success: true, avatarVersion, url: `/avatars/${deviceId}.jpg` });
    } catch (e) {
        console.error('[avatar] 切换历史头像失败:', e);
        res.status(500).json({ success: false, error: '服务端处理失败: ' + e.message });
    }
});

/** 删除某历史版本（当前正在使用的版本不可删，避免"我的头像"本身失效） */
app.delete('/api/device/:deviceId/avatar/v/:version', (req, res) => {
    const deviceId = sanitizeDeviceId(req.params.deviceId);
    const version = Number(req.params.version);
    if (!deviceId) return res.status(400).json({ success: false, error: '非法 deviceId' });
    if (!Number.isInteger(version) || version <= 0) {
        return res.status(400).json({ success: false, error: '非法 version' });
    }
    const current = deviceRegistry.getAvatarVersion(deviceId) || 0;
    if (version === current) {
        return res.status(409).json({ success: false, error: '不能删除当前正在使用的头像' });
    }
    const f = path.join(avatarDirOf(deviceId), `v${version}.jpg`);
    try {
        if (!fs.existsSync(f)) return res.status(404).json({ success: false, error: '该版本不存在' });
        fs.unlinkSync(f);
        res.json({ success: true, version });
    } catch (e) {
        console.error('[avatar] 删除版本失败:', e);
        res.status(500).json({ success: false, error: '服务端处理失败: ' + e.message });
    }
});

/**
 * 发布新版本：上传 APK，服务端从二进制 AndroidManifest.xml 自动解析 versionName/versionCode，
 * 解析成功以解析值为准（覆盖手填，防止手填错），失败则使用手填值。
 * 落盘：覆盖根目录 starclick.apk（已被静态托管），并写 updates/latest.json。
 */
app.post('/api/app/publish', requirePageAuthJson, upload.single('apk'), (req, res) => {
    try {
        if (!req.file) {
            return res.json({ success: false, message: '未收到 APK 文件' });
        }
        const apkBuf = req.file.buffer;
        const parsed = parseApkVersion(apkBuf);

        // 手填值优先用于兜底，但若解析成功则以解析为准
        let versionName = (req.body.versionName || '').trim();
        let versionCode = parseInt(req.body.versionCode || '', 10);
        const autoName = parsed.versionName || '';
        const autoCode = parsed.versionCode || '';

        if (autoCode) {
            versionCode = parseInt(autoCode, 10);
        }
        if (autoName) {
            versionName = autoName;
        }

        if (!versionName || !versionCode || isNaN(versionCode)) {
            return res.json({
                success: false,
                message: '无法识别版本号。APK 解析失败，请手动填写版本号与版本代码后重试。'
            });
        }

        // 落盘 APK：统一存放到 updates/ 目录（不再在根目录保留 starclick.apk）
        fs.writeFileSync(path.join(UPDATES_DIR, `starclick-${versionCode}.apk`), apkBuf);

        const publishedAt = new Date().toISOString();

        // 写 latest.json
        const latest = {
            versionName,
            versionCode,
            apkUrl: `/api/app/download/${versionCode}`,
            size: apkBuf.length,
            note: (req.body.note || '').toString().trim(),
            parsedFromApk: !!(autoName || autoCode),
            publishedAt
        };
        safeWriteJSON(LATEST_JSON, latest);

        // 写每个版本独立的元数据文件（历史版本页 / 单版本下载使用）
        safeWriteJSON(path.join(UPDATES_DIR, `starclick-${versionCode}.json`), latest);

        console.log(`[app/publish] 发布成功 v${versionName} (code ${versionCode}), 自动解析=${latest.parsedFromApk}, 大小=${(apkBuf.length / 1024 / 1024).toFixed(1)}MB`);
        res.json({ success: true, message: '发布成功', data: latest });
    } catch (e) {
        console.error('[app/publish] 失败:', e);
        res.json({ success: false, message: '发布异常：' + e.message });
    }
});

/**
 * 仅解析 APK 版本号（不落盘、不发布），用于发布页面选文件后自动回填。
 */
app.post('/api/app/parse', upload.single('apk'), (req, res) => {
    try {
        if (!req.file) {
            return res.json({ success: false, message: '未收到 APK 文件' });
        }
        const parsed = parseApkVersion(req.file.buffer);
        const versionName = (req.body.versionName || '').trim() || parsed.versionName;
        const versionCode = parsed.versionCode || (req.body.versionCode || '').trim();
        res.json({
            success: true,
            data: {
                versionName,
                versionCode,
                parsedFromApk: !!(parsed.versionName || parsed.versionCode),
                fileName: req.file.originalname,
                size: req.file.buffer.length
            }
        });
    } catch (e) {
        console.error('[app/parse] 失败:', e);
        res.json({ success: false, message: '解析异常：' + e.message });
    }
});

/**
 * 查询最新版本信息（APP 检查更新调用）。
 */
app.get('/api/app/latest', (req, res) => {
    const latest = safeReadJSON(LATEST_JSON, null);
    if (latest) {
        res.json({ success: true, data: latest });
    } else {
        res.json({ success: false, message: '暂无已发布版本', data: null });
    }
});

/**
 * 查询历史所有已发布版本（历史版本页调用）。
 * 扫描 updates/ 下的 starclick-<code>.json 与对应 .apk，按 versionCode 倒序返回。
 * 每个版本含独立下载地址 /api/app/download/<versionCode>。
 */
app.get('/api/app/history', (req, res) => {
    try {
        if (!fs.existsSync(UPDATES_DIR)) {
            return res.json({ success: true, versions: [], total: 0 });
        }
        // 先收集每个 versionCode 的元数据（优先读 .json，缺失则由文件名兜底）
        const metas = new Map();
        const files = fs.readdirSync(UPDATES_DIR);
        // 1) 读元数据 json
        files.filter(f => /^starclick-(\d+)\.json$/.test(f)).forEach(f => {
            const code = parseInt(f.match(/^starclick-(\d+)\.json$/)[1], 10);
            const meta = safeReadJSON(path.join(UPDATES_DIR, f), null);
            if (meta) metas.set(code, meta);
        });
        // 2) 补齐只有 .apk 没有 .json 的历史文件（兼容旧发布流程）
        files.filter(f => /^starclick-(\d+)\.apk$/.test(f)).forEach(f => {
            const code = parseInt(f.match(/^starclick-(\d+)\.apk$/)[1], 10);
            const apkPath = path.join(UPDATES_DIR, f);
            if (!metas.has(code)) {
                metas.set(code, {
                    versionName: String(code),
                    versionCode: code,
                    size: fs.statSync(apkPath).size,
                    note: '',
                    publishedAt: null
                });
            }
        });
        const versions = Array.from(metas.values())
            .map(v => ({
                versionName: v.versionName,
                versionCode: v.versionCode,
                size: v.size,
                note: v.note || '',
                parsedFromApk: !!v.parsedFromApk,
                publishedAt: v.publishedAt || null,
                apkUrl: `/api/app/download/${v.versionCode}`,
                isLatest: (metas.size > 0 && v.versionCode === Math.max(...Array.from(metas.keys())))
            }))
            .sort((a, b) => Number(b.versionCode) - Number(a.versionCode));
        res.json({ success: true, versions, total: versions.length });
    } catch (e) {
        console.error('[app/history] 失败:', e);
        res.json({ success: false, message: '读取历史版本失败：' + e.message, versions: [], total: 0 });
    }
});

/**
 * 单版本 APK 下载（历史版本页「下载」按钮调用）。
 * 文件不存在返回 404。
 */
app.get('/api/app/download/:versionCode', (req, res) => {
    const code = parseInt(req.params.versionCode, 10);
    if (!code || code <= 0) {
        return res.status(400).json({ success: false, message: '非法的版本代码' });
    }
    const apkPath = path.join(UPDATES_DIR, `starclick-${code}.apk`);
    if (!fs.existsSync(apkPath)) {
        return res.status(404).json({ success: false, message: `版本 ${code} 的安装包不存在` });
    }
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Content-Type', 'application/vnd.android.package-archive');
    res.setHeader('Content-Disposition', `attachment; filename="starclick-v${code}.apk"`);
    res.setHeader('Cache-Control', 'no-cache');
    res.sendFile(apkPath);
});

/**
 * 删除单个历史版本（同时删除 .apk 与 .json 实际文件，并维护 latest.json）。
 * 若删除的是当前线上最新版，则把 latest.json 指向剩余版本中 versionCode 最大者，没有则置空。
 */
app.delete('/api/app/version/:versionCode', (req, res) => {
    const code = parseInt(req.params.versionCode, 10);
    if (!code || code <= 0) {
        return res.status(400).json({ success: false, message: '非法的版本代码' });
    }
    const apkPath = path.join(UPDATES_DIR, `starclick-${code}.apk`);
    const jsonPath = path.join(UPDATES_DIR, `starclick-${code}.json`);
    if (!fs.existsSync(apkPath) && !fs.existsSync(jsonPath)) {
        return res.status(404).json({ success: false, message: `版本 ${code} 不存在` });
    }
    try {
        if (fs.existsSync(apkPath)) fs.unlinkSync(apkPath);
        if (fs.existsSync(jsonPath)) fs.unlinkSync(jsonPath);

        // 维护 latest.json：若被删的是当前最新，则刷新为剩余最大版本
        const latest = safeReadJSON(LATEST_JSON, null);
        if (latest && Number(latest.versionCode) === code) {
            // 重新扫描剩余版本，取 versionCode 最大者
            let maxCode = -1;
            if (fs.existsSync(UPDATES_DIR)) {
                fs.readdirSync(UPDATES_DIR)
                    .filter(f => /^starclick-(\d+)\.json$/.test(f))
                    .forEach(f => {
                        const c = parseInt(f.match(/^starclick-(\d+)\.json$/)[1], 10);
                        if (c > maxCode) maxCode = c;
                    });
            }
            if (maxCode > 0) {
                const newLatest = safeReadJSON(path.join(UPDATES_DIR, `starclick-${maxCode}.json`), null);
                safeWriteJSON(LATEST_JSON, newLatest || {
                    versionName: String(maxCode), versionCode: maxCode,
                    apkUrl: `/api/app/download/${maxCode}`, size: 0, note: '', publishedAt: null
                });
            } else {
                // 没有剩余版本，清空 latest
                if (fs.existsSync(LATEST_JSON)) fs.unlinkSync(LATEST_JSON);
            }
        }
        res.json({ success: true, message: `版本 ${code} 已删除` });
    } catch (e) {
        console.error('[app/version delete] 失败:', e);
        res.status(500).json({ success: false, message: '删除失败：' + e.message });
    }
});

// 便捷路由：浏览器访问 /versions 直接打开历史版本页
app.get('/versions', requirePageAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'history.html'));
});

// ===================== 数据迁移（老服务器导出 / 新服务器覆盖导入） =====================
// 入口页面 /migrate；接口 /api/migrate/export、/api/migrate/import 均需后台登录态。
// 迁移包只含运行时数据（见 migrate.js 顶部说明），不含源码，新服务器 git clone 后即可导入。
const migrate = require('./migrate');
const MIGRATE_UPLOAD_TMP = path.join(__dirname, 'backups', '_uploads');
// 上传先流式落临时盘再处理，避免超大 zip 直接打爆内存（multer.memoryStorage 不适合 GB 级文件）
const migrateUpload = multer({
    storage: multer.diskStorage({
        destination: (req, file, cb) => {
            try { fs.mkdirSync(MIGRATE_UPLOAD_TMP, { recursive: true }); cb(null, MIGRATE_UPLOAD_TMP); }
            catch (e) { cb(e); }
        },
        filename: (req, file, cb) => cb(null, `upload_${Date.now()}_${crypto.randomBytes(6).toString('hex')}.zip`)
    }),
    limits: { fileSize: migrate.limits.maxTotalBytes, files: 1 }
});

app.get('/migrate', requirePageAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'migrate.html'));
});

// 导出改为异步流式任务：发起后立即返回 jobId，页面轮询进度，完成后再流式下载。
// 旧实现同步 readFileSync + toBuffer 会占死 Node 单线程、内存翻倍，GB 级数据下页面全部无响应。
app.get('/api/migrate/export/start', requirePageAuthJson, (req, res) => {
    try {
        const job = migrate.startExportJob({ rootDir: __dirname, kind: 'export' });
        res.json({ success: true, jobId: job.id });
    } catch (e) {
        console.error('[migrate] 发起导出失败:', e);
        res.status(e.status || 500).json({ success: false, error: e.message || '发起导出失败' });
    }
});

app.get('/api/migrate/export/progress', requirePageAuthJson, (req, res) => {
    try {
        const job = migrate.getExportJob(req.query.jobId);
        if (!job) return res.status(404).json({ success: false, error: '导出任务不存在或已过期' });
        res.json({ success: true, job });
    } catch (e) {
        res.status(500).json({ success: false, error: e.message || '查询进度失败' });
    }
});

app.post('/api/migrate/export/cancel', requirePageAuthJson, (req, res) => {
    try {
        const ok = migrate.cancelExportJob(req.body && req.body.jobId);
        res.json({ success: ok });
    } catch (e) {
        res.status(500).json({ success: false, error: e.message || '取消失败' });
    }
});

// 完成后的包走流式下载：createReadStream 直接 pipe，不整包入内存
app.get('/api/migrate/export/download', requirePageAuthJson, (req, res) => {
    let result;
    try {
        result = migrate.readExportResult(req.query.jobId);
    } catch (e) {
        return res.status(e.status || 400).json({ success: false, error: e.message || '下载失败' });
    }
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', `attachment; filename="${result.name}"`);
    res.setHeader('Cache-Control', 'no-store');
    // Content-Length 必须是 zip 文件真实大小（含头部/中央目录/manifest），
    // 不能用 job.bytesTotal（仅原始数据之和），否则浏览器按错误长度截断 → 压缩包损坏。
    try { res.setHeader('Content-Length', String(fs.statSync(result.path).size)); }
    catch (e) { /* stat 失败则不设，交给流式传输自行处理 */ }
    const rs = fs.createReadStream(result.path);
    rs.on('error', (err) => {
        console.error('[migrate] 导出下载失败:', err);
        if (!res.headersSent) res.status(500).json({ success: false, error: '读取导出文件失败' });
        else res.destroy(err);
    });
    rs.pipe(res);
});

// 导入改为异步任务：上传仍流式落临时盘，落盘后立即返回 jobId；后台执行校验/备份/覆盖，
// 页面轮询进度。旧的同步 importZipBuffer 会占死 Node 单线程，期间所有页面无响应。
app.post('/api/migrate/import', requirePageAuthJson, migrateUpload.single('file'), (req, res) => {
    const tmp = req.file && req.file.path;
    try {
        if (!tmp || !fs.existsSync(tmp)) {
            return res.status(400).json({ success: false, error: '请选择 .zip 迁移包' });
        }
        const job = migrate.startImportJob({
            rootDir: __dirname,
            tmpPath: tmp,
            onApplied: () => {
                // 覆盖导入后热重载「磁盘派生缓存」，避免旧内存快照被写回新数据。
                // 连接态（online/sessions）保持不动；dotenv、TLS 证书等启动时读取的状态仍需重启生效。
                try { remoteAssist.reloadDiskCaches(); } catch (e) { console.warn('[migrate] 重载远程协助缓存失败:', e && e.message); }
                try { deviceRegistry.reloadFromDisk(); } catch (e) { console.warn('[migrate] 重载设备档案索引失败:', e && e.message); }
                emojiCatalogCache = null;
                emojiCatalogCacheAt = 0;
                try { remoteAssist.broadcastEmojiCatalogUpdate(); } catch (e) { /* 忽略 */ }
            }
        });
        res.json({ success: true, jobId: job.id, message: '迁移任务已在后台启动，请轮询进度' });
    } catch (e) {
        // 护栏：任务未能启动（例如已有任务在跑）时必须删掉本次上传的临时文件，避免备份目录残留
        if (tmp) { try { fs.unlinkSync(tmp); } catch (_) { /* 忽略 */ } }
        console.error('[migrate] 发起导入失败:', e);
        res.status(e.status || 500).json({ success: false, error: e.message || '发起导入失败' });
    }
});

app.get('/api/migrate/import/progress', requirePageAuthJson, (req, res) => {
    try {
        const job = migrate.getImportJob(req.query.jobId);
        if (!job) return res.status(404).json({ success: false, error: '导入任务不存在或已过期' });
        res.json({ success: true, job });
    } catch (e) {
        res.status(500).json({ success: false, error: e.message || '查询进度失败' });
    }
});

app.post('/api/migrate/import/cancel', requirePageAuthJson, (req, res) => {
    try {
        res.json(migrate.cancelImportJob(req.body && req.body.jobId));
    } catch (e) {
        res.status(500).json({ success: false, error: e.message || '取消失败' });
    }
});

// ---- 服务端留存包：列表 / 下载（均需后台登录态；自动滚动只留最新，不提供手动删除） ----
app.get('/api/migrate/backups', requirePageAuthJson, (req, res) => {
    try {
        res.json({ success: true, items: migrate.listBackups(__dirname) });
    } catch (e) {
        res.status(e.status || 500).json({ success: false, error: e.message || '读取留存包失败' });
    }
});

app.get('/api/migrate/backups/download', requirePageAuthJson, (req, res) => {
    try {
        const item = migrate.readBackup(__dirname, req.query.name);
        res.setHeader('Content-Type', 'application/zip');
        res.setHeader('Content-Disposition', `attachment; filename="${encodeURIComponent(item.name)}"`);
        res.setHeader('Cache-Control', 'no-store');
        res.send(item.buffer);
    } catch (e) {
        res.status(e.status || 500).json({ success: false, error: e.message || '下载失败' });
    }
});

// ===================== 自签名证书自动生成（免费、无需域名、随启动） =====================
// 服务端启动时若 data/certs 下无证书，用纯 JS 库 selfsigned 生成一张自签名证书（有效期 10 年）。
// 证书仅含 CN（无需 IP SAN）：Android 客户端采用「首次信任学习(TOFU)式公钥锁定」+ 自定义主机名
// 校验，不依赖证书里的主机名/IP。MediaMTX 可复用同一张证书实现 HTTPS（见 MEDIAMTX_BASE）。
const CERT_DIR = path.join(__dirname, 'data', 'certs');
const CERT_KEY = path.join(CERT_DIR, 'starclick.key');
const CERT_CRT = path.join(CERT_DIR, 'starclick.crt');
function ensureTls() {
    if (fs.existsSync(CERT_KEY) && fs.existsSync(CERT_CRT)) {
        try { return { key: fs.readFileSync(CERT_KEY), cert: fs.readFileSync(CERT_CRT) }; }
        catch (e) { console.error('[tls] 读取已有证书失败:', e.message); }
    }
    try {
        fs.mkdirSync(CERT_DIR, { recursive: true });
        // 生成自签名证书：CN 即可，无需 IP SAN（客户端按公钥 pin 信任 + 跳过主机名校验）。
        const attrs = [{ name: 'commonName', value: 'StarClick-SelfSigned' }];
        const pems = selfsigned.generate(attrs, { days: 3650, keySize: 2048 });
        fs.writeFileSync(CERT_KEY, pems.private);
        fs.writeFileSync(CERT_CRT, pems.cert);
        console.log('[tls] 已自动生成自签名证书(有效期10年，无需域名，纯JS库 selfsigned):', CERT_CRT);
        return { key: pems.private, cert: pems.cert };
    } catch (e) {
        console.error('[tls] 自动生成自签名证书失败（请确认已执行 npm install 安装 selfsigned 依赖）:', e.message);
        return null;
    }
}

const tlsOpts = ensureTls();
let server;
if (tlsOpts) {
    server = https.createServer(tlsOpts, app);
    console.log('[tls] HTTPS 已启用（自签名证书）');
} else {
    console.warn('[tls] 未启用 HTTPS，回退明文 HTTP（不安全！请确认已 npm install 安装 selfsigned 依赖后重启）');
    server = http.createServer(app);
}

// 真实设备身份校验：基于每台设备注册时下发/持久化的 deviceSecret（共享密钥）。
// - 设备已有 secret：必须 token===secret，否则拒绝连接（杜绝冒充设备）。
// - 老设备（历史无 secret）：向后兼容放行（仅告警），待其重装/重注册后自动补发 secret。
remoteAssist.registerVerify((deviceId, token) => {
    if (!deviceId) return false;
    const secret = deviceRegistry.getDeviceSecretSync(deviceId);
    if (!secret) {
        console.warn('[auth] 老设备无 secret，向后兼容放行:', deviceId && deviceId.slice(-8));
        return true;
    }
    // 客户端未携带密钥（老客户端/重装/尚未持久化 secret）：向后兼容放行，
    // 待其重注册或客户端补发 secret 后（token 非空且匹配）自动转为强校验。
    if (!token) {
        console.warn('[auth] 设备已有 secret 但客户端未携带 token，向后兼容放行:', deviceId && deviceId.slice(-8));
        return true;
    }
    return token === secret;
});

// 端口占用等致命启动错误的显式处理。
// 背景：ws 库在 attach() 时把 httpServer 的 'error' 事件转接到了 WebSocketServer
// （node_modules/ws/lib/websocket-server.js 中 error: this.emit.bind(this,'error')），
// 于是 listen 失败会被误标成 [WSS-ERROR]；更糟的是因为有监听器，Node 认为错误
// 已被处理、进程不会崩溃，从而留下「进程活着但根本没监听端口」的僵尸态——重启看似
// 成功、实际旧进程仍在服务，排查极其困难。这里显式拦截并以非 0 退出，
// 让 pm2 按 min_uptime/max_restarts 策略干净重启或停机，同时给出可操作的排查命令。
server.on('error', (err) => {
    if (err && err.code === 'EADDRINUSE') {
        console.error('============================================================');
        console.error(` [启动失败] 端口 ${PORT} 已被占用，服务无法监听 (EADDRINUSE)`);
        console.error('------------------------------------------------------------');
        console.error(' 常见原因：上一个服务进程未退出、pm2 重复启动同一应用，或端口被其它程序占用。');
        console.error(' 生产 pm2 环境排查步骤：');
        console.error('   1) pm2 list                       查看是否有多份实例/残留进程');
        console.error('   2) pm2 delete <应用名>             删除旧实例后重新 pm2 start');
        console.error('   3) lsof -i :' + PORT + '              找出占用端口的进程 PID');
        console.error('   4) kill -9 <PID>                   结束占用进程后再启动');
        console.error('============================================================');
    } else {
        console.error('[server] 监听失败:', err && err.message, err && err.stack);
    }
    // 非 0 退出：node 对未处理 server error 的默认行为本就是崩溃；
    // ws 意外吞掉了它，这里恢复该行为，避免僵尸进程。
    process.exit(1);
});

server.listen(PORT, HOST, () => {
    console.log('=================================');
    console.log('  StarClick Web Server v2.0');
    console.log('  应用使用记录云端存储');
    console.log('=================================');
    console.log(`服务运行在: ${(tlsOpts ? 'https' : 'http')}://${HOST}:${PORT}`);
    console.log(`环境: ${process.env.NODE_ENV || 'development'}`);
    console.log(`启动时间: ${new Date().toLocaleString('zh-CN')}`);
    console.log('=================================');
    console.log('可用的API接口:');
    console.log(`  GET  /                          服务器信息`);
    console.log(`  GET  /api/health                健康检查`);
    console.log(`  POST /api/device/register       注册设备`);
    console.log(`  GET  /api/devices               获取设备列表`);
    console.log(`  PUT  /api/device/:id/name       更新设备名称`);
    console.log(`  POST /api/usage/sync            增量同步记录`);
    console.log(`  GET  /api/usage/:id/:date       获取日期数据`);
    console.log(`  GET  /api/usage/:id/range       获取范围数据`);
    console.log(`  POST /api/remote/subscription   远程协助套餐`);
    console.log(`  WS   /ws/remote                 远程协助信令通道`);
    console.log('=================================');
});

// 挂载远程协助 WebSocket 信令通道（复用同一 HTTP/HTTPS 服务，不另起端口）
remoteAssist.attach(server);
remoteAssist.startTimeoutWatchdog();
console.log('[remote] 远程协助信令模块已挂载: /ws/remote');

// 通话录音归档：分块上传 / 终稿转写 / 点句回听切片 / 磁盘占用
const callRecording = require('./call-recording');
callRecording.attachRoutes(app);
// 续跑上次未完成的转写任务（服务重启后仍能从已完成的分段继续）
require('./call-transcript').resumePending();
// 服务重启会丢掉 onCallEnded 的兜底定时器：补归档「有分块但没人 finalize」的掉线轨
callRecording.resumeAutoFinalize();
// 本地 ASR 模型自检：缺失时自动下载一次；失败只告警，不阻塞通话
require('./scripts/download-model').ensureModels((msg) => console.log(msg))
    .catch(e => console.warn('[asr-setup] 模型检查失败:', e.message));
// ffmpeg 自检：缺失时外网优先、国内镜像兜底自动下载一次；后台异步，失败只告警，不阻塞启动
require('./scripts/ensure-ffmpeg').ensureFfmpeg((msg) => console.log(msg));

// 只读内存探针：独立模块，MEMORY_PROBE=0 可一键关闭；必须注册在 404 兜底之前。
require('./memory-probe').attach(app, server, { authorize: requirePageAuthJson });

// 404 兜底与错误处理中间件必须放在所有路由之后，否则会拦截后续注册的路由
app.use((req, res) => {
    console.log('[404] 未匹配路由:', req.method, req.originalUrl || req.url, 'path=', req.path);
    res.status(404).json({
        success: false,
        error: '未找到该接口',
        path: req.path,
        method: req.method
    });
});

app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    // 护栏：迁移包上传在 multer 阶段就失败（超限 / 非法表单）时，清掉已落盘的临时文件，
    // 避免 backups/_uploads 持续堆积；正常失败路径由 import job 或路由自行清理。
    if (String(req.originalUrl || '').indexOf('/api/migrate/import') === 0 && req.file && req.file.path) {
        try { fs.unlinkSync(req.file.path); } catch (_) { /* 忽略 */ }
    }
    // multer 限制类错误：换算成中文可读原因，避免前端只收到「服务器内部错误」
    let status = err.status || 500;
    let reason = err.message || '未知错误';
    if (err.code === 'LIMIT_FILE_SIZE') {
        // 迁移包上传上限（2GB）与表情上传上限（10MB）不同，按请求路径给出正确文案
        const isMigrate = String(req.originalUrl || '').indexOf('/api/migrate/import') === 0;
        const limit = isMigrate ? migrate.limits.maxTotalBytes : EMOJI_UPLOAD_MAX_BYTES;
        reason = `单个文件过大（上限 ${migrate.formatBytes(limit)}）`;
    } else if (err.code === 'LIMIT_FILE_COUNT' || err.code === 'LIMIT_UNEXPECTED_FILE') {
        reason = `单次上传文件数量过多（最多 ${MAX_EMOJI_BATCH} 个）`;
    }
    console.error(`[server-error] ${req.method} ${req.originalUrl} -> ${reason}`);
    if (err.stack) console.error(err.stack);
    res.status(status).json({
        success: false,
        error: reason,
        message: err.message || reason
    });
});

module.exports = app;
