'use strict';

/**
 * WPS 表单抢提交助手 — 单进程 Node 20 服务，零第三方依赖。
 * 账号系统 + WPS 会话直连 + 服务器定时提交。
 */

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const PORT = Number(process.env.PORT || 8000);
const HOST = '0.0.0.0';
const PUBLIC_DIR = path.join(__dirname, 'public');
const DATA_DIR = path.join(process.env.TMPDIR || '/tmp', 'wps-form-grabber');
const DATA_FILE = path.join(DATA_DIR, 'data.json');

const SESSION_TTL = 30 * 24 * 3600 * 1000;
const MAX_BODY = 128 * 1024;
const SUBMIT_TIMEOUT = 25000;
const BJ_OFFSET = 8 * 3600 * 1000;

// ---------------------------------------------------------------------------
// 数据存储（单实例内存 + TMPDIR 快照；重启后 WPS 会话需重新粘贴）
// ---------------------------------------------------------------------------

let db = { users: {}, sessions: {}, profiles: {} };
const wpsSessions = new Map(); // userId -> { cookie, savedAt }
const tasks = new Map(); // taskId -> task
const lastTaskByUser = new Map(); // userId -> taskId
let saveTimer = null;

function loadDb() {
  try {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object') {
      db.users = parsed.users && typeof parsed.users === 'object' ? parsed.users : {};
      db.sessions = parsed.sessions && typeof parsed.sessions === 'object' ? parsed.sessions : {};
      db.profiles = parsed.profiles && typeof parsed.profiles === 'object' ? parsed.profiles : {};
    }
  } catch (_) {
    /* 首次启动或快照丢失时使用空状态。 */
  }
  const now = Date.now();
  for (const [key, value] of Object.entries(db.sessions)) {
    if (!value || value.exp < now || !db.users[value.userId]) delete db.sessions[key];
  }
}

function saveDb() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    try {
      fs.mkdirSync(DATA_DIR, { recursive: true });
      const tmp = `${DATA_FILE}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(db));
      fs.renameSync(tmp, DATA_FILE);
    } catch (err) {
      console.error('[store] 写入用户数据失败:', err.message);
    }
  }, 200);
  if (saveTimer.unref) saveTimer.unref();
}

// ---------------------------------------------------------------------------
// 通用工具
// ---------------------------------------------------------------------------

class AppError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

function clean(value) {
  return String(value ?? '')
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function bjText(ts) {
  const n = Number(ts);
  if (!Number.isFinite(n) || n <= 0) return '未设置';
  return new Date(n + BJ_OFFSET).toISOString().slice(0, 19).replace('T', ' ') + '（北京时间）';
}

function parseCookies(header) {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        reject(new AppError(413, '请求内容过大'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      if (!text) return resolve({});
      try {
        const data = JSON.parse(text);
        resolve(data && typeof data === 'object' ? data : {});
      } catch (_) {
        reject(new AppError(400, '请求体不是合法 JSON'));
      }
    });
    req.on('error', reject);
  });
}

function clientIp(req) {
  return req.socket.remoteAddress || 'unknown';
}

// 简易登录限流：每 IP 每分钟 12 次
const attempts = new Map();
function rateLimit(req) {
  const key = `${clientIp(req)}:${Math.floor(Date.now() / 60000)}`;
  const count = (attempts.get(key) || 0) + 1;
  attempts.set(key, count);
  if (attempts.size > 5000) attempts.clear();
  if (count > 12) throw new AppError(429, '操作过于频繁，请稍后再试');
}

// ---------------------------------------------------------------------------
// 账号与会话
// ---------------------------------------------------------------------------

function sessionCookie(token, req) {
  const secure = String(req.headers['x-forwarded-proto'] || '').toLowerCase() === 'https';
  const parts = [
    `sid=${token}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.floor(SESSION_TTL / 1000)}`,
  ];
  if (secure) parts.push('Secure');
  return parts.join('; ');
}

function createSession(userId, req, res) {
  const token = crypto.randomBytes(24).toString('base64url');
  db.sessions[sha256(token)] = { userId, exp: Date.now() + SESSION_TTL };
  saveDb();
  res.setHeader('Set-Cookie', sessionCookie(token, req));
}

function currentUser(req) {
  const sid = parseCookies(req.headers.cookie).sid;
  if (!sid) return null;
  const key = sha256(sid);
  const session = db.sessions[key];
  if (!session) return null;
  if (session.exp < Date.now()) {
    delete db.sessions[key];
    saveDb();
    return null;
  }
  return db.users[session.userId] || null;
}

function findUserByName(name) {
  const target = String(name).toLowerCase();
  return Object.values(db.users).find((u) => u.username.toLowerCase() === target) || null;
}

function publicUser(user) {
  return { id: user.id, username: user.username, createdAt: user.createdAt };
}

function registerUser(req, res, body) {
  rateLimit(req);
  const username = String(body.username || '').trim();
  const password = String(body.password || '');
  if (username.length < 3 || username.length > 32 || /\s/.test(username)) {
    throw new AppError(400, '用户名需 3–32 个字符，且不能包含空格');
  }
  if (password.length < 8 || password.length > 128) {
    throw new AppError(400, '密码需 8–128 个字符');
  }
  if (findUserByName(username)) throw new AppError(409, '该用户名已被注册');
  const salt = crypto.randomBytes(16).toString('hex');
  const user = {
    id: crypto.randomUUID(),
    username,
    salt,
    passHash: hashPassword(password, salt),
    deviceId: crypto.randomBytes(16).toString('base64url'),
    createdAt: Date.now(),
  };
  db.users[user.id] = user;
  db.profiles[user.id] = {};
  saveDb();
  createSession(user.id, req, res);
  sendJson(res, 200, { user: publicUser(user) });
}

function loginUser(req, res, body) {
  rateLimit(req);
  const user = findUserByName(String(body.username || '').trim());
  const password = String(body.password || '');
  if (!user || !safeEqualHex(hashPassword(password, user.salt), user.passHash)) {
    throw new AppError(401, '用户名或密码不正确');
  }
  createSession(user.id, req, res);
  sendJson(res, 200, { user: publicUser(user) });
}

function logoutUser(req, res) {
  const sid = parseCookies(req.headers.cookie).sid;
  if (sid) {
    delete db.sessions[sha256(sid)];
    saveDb();
  }
  const user = currentUser(req);
  if (user) wpsSessions.delete(user.id);
  res.setHeader('Set-Cookie', 'sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0');
  sendJson(res, 200, { ok: true });
}

// ---------------------------------------------------------------------------
// WPS 客户端
// ---------------------------------------------------------------------------

function parseFormUrl(input) {
  let url;
  try {
    url = new URL(String(input || '').trim());
  } catch (_) {
    throw new AppError(400, '链接格式不正确，请粘贴完整表单地址');
  }
  const host = url.hostname.toLowerCase();
  const api = host === 'f.kdocs.cn'
    ? 'https://f-api.kdocs.cn'
    : host === 'f.wps.cn'
      ? 'https://f-api.wps.cn'
      : null;
  if (!api) throw new AppError(400, '仅支持 f.wps.cn 或 f.kdocs.cn 的 WPS 表单链接');
  const match = url.pathname.match(/\/ksform\/w\/write\/([A-Za-z0-9_-]+)/);
  if (!match) throw new AppError(400, '未从链接中识别到表单编号，请使用填写页地址（包含 /ksform/w/write/）');
  const urlId = match[1];
  return {
    api,
    urlId,
    formKey: `${host}:${urlId}`,
    formUrl: `https://${host}/ksform/w/write/${urlId}`,
  };
}

function unquote(value) {
  return String(value || '').replace(/\\(["'])/g, '$1');
}

/**
 * 支持四种粘贴内容：
 * 1. 纯 Cookie 值（name=value; ...）
 * 2. Chrome/Edge 的 “复制 → 以 cURL 格式复制” 整段命令
 * 3. 开发者工具“应用 / Application → Cookie”表格选中复制出的制表符文本
 * 4. fetch/对象字面量或原始请求头块
 */
function extractCookieTable(text) {
  if (!text.includes('\t')) return '';
  const pairs = [];
  for (const line of text.split(/\r?\n/)) {
    const cols = line.split('\t');
    if (cols.length < 2) continue;
    const name = cols[0].trim();
    const value = cols[1].trim();
    if (!name || /^name$/i.test(name)) continue;
    if (!/^[A-Za-z0-9_.-]+$/.test(name)) continue;
    pairs.push(`${name}=${value}`);
  }
  return pairs.length ? pairs.join('; ') : '';
}

function extractCookie(rawInput) {
  const text = String(rawInput || '').trim();
  if (!text) throw new AppError(400, '请先粘贴 WPS 登录 Cookie 或整段请求');

  const table = extractCookieTable(text);
  if (table) return table;

  const looksLikeRequest = /curl\s|--header|-H\s|fetch\s*\(|["']?cookie["']?\s*:/i.test(text);
  if (!looksLikeRequest) return text;

  const collected = [];
  let match;

  // cURL 的 -b / --cookie
  const bRe = /(?:^|\s)(?:-b|--cookie)\s+\$?(?:'([^']*)'|"([^"]*)")/g;
  while ((match = bRe.exec(text))) {
    const value = unquote(match[1] ?? match[2]);
    if (value) collected.push(value);
  }

  // cURL 的 -H 'cookie: ...' / --header
  const hRe = /(?:^|\s)(?:-H|--header)\s+\$?(?:'([^']*)'|"([^"]*)")/g;
  while ((match = hRe.exec(text))) {
    const header = unquote(match[1] ?? match[2]);
    const idx = header.indexOf(':');
    if (idx > 0 && header.slice(0, idx).trim().toLowerCase() === 'cookie') {
      collected.push(header.slice(idx + 1).trim());
    }
  }

  // fetch / 对象字面量里的 "cookie": "..."
  if (!collected.length) {
    const jsonRe = /["']?cookie["']?\s*:\s*"((?:[^"\\]|\\.)*)"/i;
    if ((match = jsonRe.exec(text))) collected.push(unquote(match[1]));
  }

  // 原始请求头块
  if (!collected.length) {
    for (const line of text.split(/\r?\n/)) {
      const header = line.match(/^\s*cookie\s*:\s*(.+)$/i);
      if (header) collected.push(header[1].trim());
    }
  }

  if (!collected.length) {
    throw new AppError(
      400,
      '粘贴内容里没有找到 Cookie 请求头。请在“网络”面板右键该请求，选择“复制 → 以 cURL 格式复制”，再整段粘贴。',
    );
  }
  return collected.join('; ');
}

function normalizeCookie(raw) {
  let text = extractCookie(raw).replace(/^cookie\s*:\s*/i, '').trim();
  const pairs = text.split(';').map((s) => s.trim()).filter(Boolean);
  const joined = pairs.join('; ');
  if (joined.length > 12000) throw new AppError(400, 'Cookie 过长，请确认粘贴的是请求头里的 Cookie 值');
  if (!/^[^=;\s]+=/.test(joined)) {
    throw new AppError(400, '没有识别到合法的 Cookie，应形如 name=value; name2=value2');
  }
  return joined;
}

function withCsrf(cookie) {
  const pairs = cookie.split(';').map((s) => s.trim()).filter(Boolean);
  let csrf = '';
  for (const pair of pairs) {
    const idx = pair.indexOf('=');
    if (idx > 0 && pair.slice(0, idx).toLowerCase() === 'csrf') csrf = pair.slice(idx + 1);
  }
  if (!csrf) {
    csrf = crypto.randomBytes(16).toString('hex');
    pairs.push(`csrf=${csrf}`);
  }
  return { cookie: pairs.join('; '), csrf };
}

function wpsHeaders(cookie, formUrl, deviceId) {
  const origin = new URL(formUrl).origin;
  return {
    accept: 'application/json, text/plain, */*',
    'accept-language': 'zh-CN,zh;q=0.9',
    'content-type': 'application/json',
    'client-type': 'pc',
    deviceid: deviceId,
    channel: '',
    origin,
    referer: formUrl,
    cookie,
    'user-agent':
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  };
}

function summarize(text, limit = 300) {
  const cleaned = String(text || '')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<[^>]*>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned.length > limit ? cleaned.slice(0, limit) + '…' : cleaned;
}

async function fetchCampaign(parsed, cookie, deviceId) {
  const { cookie: fullCookie } = withCsrf(cookie);
  let response;
  try {
    response = await fetch(`${parsed.api}/ksform/api/v3/campaign/${encodeURIComponent(parsed.urlId)}`, {
      headers: wpsHeaders(fullCookie, parsed.formUrl, deviceId),
      cache: 'no-store',
      signal: AbortSignal.timeout(15000),
    });
  } catch (err) {
    throw new AppError(502, `无法连接 WPS 接口：${err.name === 'TimeoutError' ? '请求超时' : err.message}`);
  }
  const text = await response.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (_) {
    /* 下面统一按非 JSON 处理。 */
  }
  if (!response.ok || !json || typeof json !== 'object') {
    throw new AppError(
      response.status === 401 || response.status === 403 ? 401 : 502,
      response.status === 401 || response.status === 403
        ? 'WPS 拒绝了这次请求（登录态可能已失效）。请重新复制 Cookie 后再试。'
        : `读取表单失败（HTTP ${response.status}）：${summarize(text)}`,
    );
  }
  if (json.code !== 0) {
    const code = json.code;
    throw new AppError(
      502,
      `读取表单失败（业务码 ${code}）：${clean(json.msg || json.message || json.result || '请在 WPS 原页面确认权限')}`,
    );
  }
  const serverDate = Date.parse(response.headers.get('date') || '');
  return { json, serverDate: Number.isFinite(serverDate) ? serverDate : 0 };
}

function normalizeCampaign(json) {
  const form = json?.data || json;
  if (!form?.questionMap || !Array.isArray(form.questionLayouts)) {
    throw new AppError(502, '未取得正式题目：请确认该链接是填写页，且 Cookie 对应账号有权限。');
  }
  const layoutIds = form.questionLayouts.filter((l) => l && l.type === 'question').map((l) => l.id);
  const order = new Map(layoutIds.map((id, index) => [id, index]));
  const questions = Object.entries(form.questionMap)
    .filter(([, q]) => q && !q.baseInfo?.delete && !q.baseInfo?.isHidden)
    .map(([id, q]) => {
      let type = 'unsupported';
      if (q.type === 'input') type = 'text';
      else if (q.type === 'select' && q.selectInfo?.multiType === 'checkbox') type = 'checkbox';
      else if (q.type === 'select' && q.selectInfo?.multiType === 'radio') type = 'radio';
      return {
        id: String(q.qid || id),
        type,
        wpsType: String(q.type || '?'),
        title: clean(q.title || '未命名题目'),
        required: !!q.baseInfo?.need,
        options: (q.selectInfo?.selects || []).map((o) => ({
          id: String(o.selectId),
          title: clean(o.val),
          val: o.val,
        })),
      };
    })
    .sort((a, b) => (order.get(a.id) ?? 1e5) - (order.get(b.id) ?? 1e5));

  if (!questions.length) throw new AppError(502, '该表单没有可填写的题目');

  const setting = form.setting?.baseSetting || {};
  const commitOptions = setting.commitConfig?.options || [];
  const warnings = [];
  const unsupported = questions.filter((q) => q.type === 'unsupported');
  if (unsupported.length) {
    warnings.push(`包含暂不支持自动提交的题型：${unsupported.map((q) => q.title).join('、')}。请回原网页处理。`);
  }
  if (commitOptions.length !== 1 || !commitOptions[0]?.id) {
    warnings.push('未识别到唯一有效的提交按钮，可能无法自动提交。');
  }
  if (form.kind && form.kind !== 'ksform') warnings.push('该表单类型不是普通表单，自动提交可能失败。');
  if (form.questionLogicMap && Object.keys(form.questionLogicMap).length) {
    warnings.push('该表单含条件逻辑（显示/隐藏题目），提交内容需自行复核。');
  }
  if (setting.checkLogin) warnings.push('该表单要求登录；是否能提交取决于你粘贴的会话。');
  if (setting.checkPhone) warnings.push('该表单含手机号验证码流程，自动提交可能失败。');
  if (setting.commitConfig?.isOnlyPhone || setting.commitConfig?.isOnlyWOA) {
    warnings.push('该表单限制了客户端，自动提交可能失败。');
  }

  return {
    formId: String(form.tableId || ''),
    title: clean(form.name || 'WPS 表单'),
    startTime: Number(setting.startTime || 0),
    editVersion: Number(form.editVersion || 0),
    token: form.token ? String(form.token) : '',
    commitOptionId: commitOptions.length === 1 && commitOptions[0]?.id ? String(commitOptions[0].id) : '',
    questions,
    warnings,
  };
}

function buildAnswers(questions, values) {
  const answers = {};
  for (const q of questions) {
    if (q.type === 'unsupported') {
      throw new AppError(400, `暂不支持题型「${q.title}」（${q.wpsType}），请回原网页手动填写`);
    }
    const raw = values[q.id];
    const empty =
      raw == null ||
      (typeof raw === 'string' && !raw.trim()) ||
      (Array.isArray(raw) && raw.length === 0);
    if (empty) {
      if (q.required) throw new AppError(400, `必填项未填写：${q.title}`);
      continue;
    }
    if (q.type === 'text') {
      answers[q.id] = { type: 'input', strValue: String(raw) };
      continue;
    }
    const selected = (Array.isArray(raw) ? raw : [raw]).map(String);
    if (q.type !== 'checkbox' && selected.length !== 1) {
      throw new AppError(400, `「${q.title}」只能选择一项`);
    }
    if (new Set(selected).size !== selected.length) {
      throw new AppError(400, `「${q.title}」存在重复选项`);
    }
    const opts = selected.map((id) => q.options.find((o) => o.id === id));
    if (opts.some((o) => !o)) throw new AppError(400, `「${q.title}」的选项已变化，请重新解析表单`);
    answers[q.id] = {
      type: 'select',
      selectValue: opts.map((o) => ({ val: o.val, addedVal: '', selectId: o.id })),
    };
  }
  if (!Object.keys(answers).length) throw new AppError(400, '没有可提交的答案');
  return answers;
}

function parseBeijingTime(value) {
  const text = String(value || '').trim();
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?$/.test(text)) {
    throw new AppError(400, '时间格式不正确，请使用页面上的时间选择器');
  }
  const withSeconds = text.length === 16 ? `${text}:00` : text;
  const ts = Date.parse(`${withSeconds}+08:00`);
  if (!Number.isFinite(ts)) throw new AppError(400, '时间无法解析，请重新选择');
  return ts;
}

// ---------------------------------------------------------------------------
// 任务调度
// ---------------------------------------------------------------------------

function logEvent(task, level, text) {
  task.events.push({ at: Date.now(), level, text });
  if (task.events.length > 200) task.events.splice(0, task.events.length - 200);
}

function publicTask(task) {
  if (!task) return null;
  return {
    id: task.id,
    formKey: task.formKey,
    title: task.title,
    target: task.target,
    targetText: bjText(task.target),
    state: task.state,
    message: task.message || '',
    createdAt: task.createdAt,
    sentAt: task.sentAt || 0,
    resultAt: task.resultAt || 0,
    timing: task.timing || null,
    events: task.events.slice(-80),
  };
}

function clearTimer(task) {
  if (task.timer) {
    clearTimeout(task.timer);
    task.timer = null;
  }
}

function scheduleTick(task) {
  if (task.state !== 'armed') return;
  const now = Date.now() + task.clockOffset;
  const remaining = task.target - now;
  if (remaining <= 0) {
    fire(task);
    return;
  }
  let delay;
  if (remaining > 60000) delay = Math.min(30000, remaining - 55000);
  else if (remaining > 5000) delay = Math.min(1000, remaining - 4500);
  else if (remaining > 1000) delay = 100;
  else if (remaining > 100) delay = 20;
  else delay = Math.max(1, remaining);
  task.timer = setTimeout(() => scheduleTick(task), delay);
  if (task.timer.unref) task.timer.unref();
}

async function fire(task) {
  if (task.state !== 'armed') return;
  clearTimer(task);
  task.state = 'sending';
  task.sentAt = Date.now();
  logEvent(task, 'info', `已发出提交请求（比目标时间晚 ${task.sentAt + task.clockOffset - task.target} ms）`);
  const { cookie, csrf } = withCsrf(task.cookie);
  const body = JSON.stringify({
    answerJson: {
      answers: task.wpsAnswers,
      answersProperty: { commitInfo: { optionId: task.commitOptionId, optionText: '' } },
      consumeTime: Math.max(0, Math.floor((Date.now() - task.createdAt) / 1000)),
    },
    phoneNumber: '',
    editVersion: task.editVersion,
    token: task.token,
    csrfmiddlewaretoken: csrf,
  });
  const startedAt = Date.now();
  let httpStatus = 0;
  try {
    const response = await fetch(
      `${task.api}/ksform/api/v3/campaign/${encodeURIComponent(task.urlId)}`,
      {
        method: 'POST',
        headers: wpsHeaders(cookie, task.formUrl, task.deviceId),
        body,
        signal: AbortSignal.timeout(SUBMIT_TIMEOUT),
      },
    );
    httpStatus = response.status;
    task.timing = { requestAt: task.sentAt, responseAt: Date.now(), httpStatus, duration: Date.now() - startedAt };
    logEvent(task, 'info', `收到响应 HTTP ${httpStatus}，往返 ${task.timing.duration} ms`);
    const text = await response.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch (_) {
      /* 非 JSON 响应按未知处理。 */
    }
    if (json && typeof json === 'object') {
      if (json.code === 0 && json.data && json.data.aid != null && String(json.data.aid) !== '') {
        task.state = 'success';
        task.aid = String(json.data.aid);
        task.message = `提交成功，WPS 记录号：${task.aid}`;
      } else if (typeof json.code === 'number' && json.code !== 0) {
        task.state = 'rejected';
        const hint = json.code === 13057 ? '（提交选项编号失效，请重新解析表单后再定时）' : '';
        task.message = `WPS 拒绝提交（${json.code}）：${clean(json.msg || json.message || json.result || '无说明')}${hint}`;
      } else {
        task.state = 'unknown';
        task.message = '响应无法确认结果，请回 WPS 原页核对，未确认前不要重复提交。';
      }
    } else if (httpStatus === 401 || httpStatus === 403) {
      task.state = 'rejected';
      task.message = `WPS 拒绝（HTTP ${httpStatus}）：${summarize(text) || '登录态可能已失效'}`;
    } else {
      task.state = 'unknown';
      task.message = `响应无法解析（HTTP ${httpStatus}）：${summarize(text) || '空响应'}。请回原页核对。`;
    }
  } catch (err) {
    task.state = 'unknown';
    const reason = err.name === 'TimeoutError' ? '请求超时' : err.message;
    task.message = `请求异常：${reason}。结果未知，请先回 WPS 原页核对，不要重复提交。`;
    task.timing = { requestAt: task.sentAt, responseAt: Date.now(), httpStatus, error: reason };
    logEvent(task, 'error', task.message);
  } finally {
    task.resultAt = Date.now();
    task.cookie = ''; // 结果出来即丢弃会话引用
    if (task.state !== 'sending' && task.events[task.events.length - 1]?.text !== task.message) {
      logEvent(task, task.state === 'success' ? 'success' : 'error', task.message);
    }
  }
}

// ---------------------------------------------------------------------------
// API 处理
// ---------------------------------------------------------------------------

async function createTask(user, body) {
  const existingId = lastTaskByUser.get(user.id);
  const existing = existingId ? tasks.get(existingId) : null;
  if (existing) {
    if (existing.state === 'armed' || existing.state === 'sending') {
      throw new AppError(409, '已有正在进行中的定时任务，请先取消');
    }
    if (existing.state === 'success' || existing.state === 'unknown') {
      throw new AppError(409, '上一次提交已发出（成功或结果未知）。请先回 WPS 原页核对，再点击“重新开始”。');
    }
  }

  const wps = wpsSessions.get(user.id);
  if (!wps || !wps.cookie) throw new AppError(400, '请先在第一步保存你的 WPS 登录会话');

  const parsed = parseFormUrl(body.url);
  const { json, serverDate } = await fetchCampaign(parsed, wps.cookie, user.deviceId);
  const schema = normalizeCampaign(json);
  if (!schema.token) throw new AppError(502, '未取得 WPS 表单校验信息，请刷新原页面后重新解析');
  if (!schema.commitOptionId) throw new AppError(502, '未识别到唯一有效的提交按钮，无法自动提交');

  const values = body.answers && typeof body.answers === 'object' ? body.answers : {};
  const wpsAnswers = buildAnswers(schema.questions, values);

  const mode = body.mode === 'custom' ? 'custom' : 'open';
  let target;
  if (mode === 'custom') {
    target = parseBeijingTime(body.targetTime);
  } else {
    if (!schema.startTime) throw new AppError(400, '该表单没有可识别的开放时间，请切换到自定义时间');
    target = schema.startTime;
  }
  if (schema.startTime && target < schema.startTime - 500) {
    throw new AppError(400, `提交时间不能早于表单开放时间（${bjText(schema.startTime)}）`);
  }
  const now = Date.now();
  if (target < now - 2000) {
    if (mode === 'custom') throw new AppError(400, '自定义时间已经过去，请重新选择');
    target = now + 500; // 表单已开放：立即提交
  }

  let clockOffset = 0;
  if (serverDate) {
    const diff = serverDate + 500 - now;
    if (Math.abs(diff) < 5000) clockOffset = diff;
  }

  const task = {
    id: crypto.randomUUID(),
    userId: user.id,
    formKey: parsed.formKey,
    api: parsed.api,
    urlId: parsed.urlId,
    formUrl: parsed.formUrl,
    title: schema.title,
    deviceId: user.deviceId,
    cookie: wps.cookie,
    token: schema.token,
    editVersion: schema.editVersion,
    commitOptionId: schema.commitOptionId,
    wpsAnswers,
    target,
    clockOffset,
    state: 'armed',
    createdAt: now,
    events: [],
  };
  logEvent(task, 'info', `表单已解析：${schema.title}；目标时间 ${bjText(target)}`);
  if (clockOffset) logEvent(task, 'info', `已按 WPS 响应头校准时钟 ${clockOffset} ms`);
  tasks.set(task.id, task);
  lastTaskByUser.set(user.id, task.id);
  scheduleTick(task);
  return task;
}

async function handleApi(req, res, pathname, method) {
  const user = currentUser(req);

  if (pathname === '/api/me' && method === 'GET') {
    return sendJson(res, 200, { user: user ? publicUser(user) : null, serverNow: Date.now() });
  }
  if (pathname === '/api/register' && method === 'POST') {
    return registerUser(req, res, await readBody(req));
  }
  if (pathname === '/api/login' && method === 'POST') {
    return loginUser(req, res, await readBody(req));
  }
  if (pathname === '/api/logout' && method === 'POST') {
    return logoutUser(req, res);
  }

  if (!user) throw new AppError(401, '请先登录本站账号');

  // 写操作的同源检查（防止跨站请求伪造）
  if (method !== 'GET') {
    const origin = req.headers.origin;
    if (origin) {
      let originHost = '';
      try {
        originHost = new URL(origin).host;
      } catch (_) {
        originHost = '';
      }
      if (originHost && originHost !== String(req.headers.host || '')) {
        throw new AppError(403, '跨站请求被拒绝');
      }
    }
  }

  if (pathname === '/api/wps/session' && method === 'GET') {
    const session = wpsSessions.get(user.id);
    return sendJson(res, 200, {
      connected: !!session,
      savedAt: session ? session.savedAt : 0,
      preview: session ? maskCookie(session.cookie) : '',
      serverNow: Date.now(),
    });
  }
  if (pathname === '/api/wps/session' && method === 'POST') {
    const body = await readBody(req);
    const cookie = normalizeCookie(body.cookie);
    wpsSessions.set(user.id, { cookie, savedAt: Date.now() });
    const names = new Set(cookie.split(';').map((p) => p.split('=')[0].trim().toLowerCase()));
    const warning = names.has('wps_sid')
      ? ''
      : '保存成功，但没有识别到 wps_sid，可能复制不完整；若解析表单提示登录失效，请用“Copy as cURL”重新获取。';
    return sendJson(res, 200, {
      connected: true,
      preview: maskCookie(cookie),
      savedAt: Date.now(),
      warning,
    });
  }
  if (pathname === '/api/wps/session' && method === 'DELETE') {
    wpsSessions.delete(user.id);
    return sendJson(res, 200, { connected: false });
  }

  if (pathname === '/api/form/inspect' && method === 'POST') {
    const body = await readBody(req);
    const wps = wpsSessions.get(user.id);
    if (!wps) throw new AppError(400, '请先在第一步保存你的 WPS 登录会话');
    const parsed = parseFormUrl(body.url);
    const { json, serverDate } = await fetchCampaign(parsed, wps.cookie, user.deviceId);
    const schema = normalizeCampaign(json);
    const profiles = db.profiles[user.id] || {};
    const saved = profiles[parsed.formKey] || null;
    return sendJson(res, 200, {
      form: {
        key: parsed.formKey,
        url: parsed.formUrl,
        title: schema.title,
        startTime: schema.startTime,
        startTimeText: bjText(schema.startTime),
        hasCommit: !!schema.commitOptionId,
        questions: schema.questions,
        warnings: schema.warnings,
        editVersion: schema.editVersion,
      },
      savedAnswers: saved ? saved.answers || {} : {},
      serverNow: Date.now(),
      wpsServerDate: serverDate || 0,
    });
  }

  if (pathname === '/api/profile' && method === 'POST') {
    const body = await readBody(req);
    const formKey = String(body.formKey || '');
    if (!formKey) throw new AppError(400, '缺少表单标识');
    const answers = body.answers && typeof body.answers === 'object' ? body.answers : {};
    db.profiles[user.id] = db.profiles[user.id] || {};
    db.profiles[user.id][formKey] = { answers, updatedAt: Date.now() };
    saveDb();
    return sendJson(res, 200, { ok: true, savedAt: Date.now() });
  }

  if (pathname === '/api/task' && method === 'POST') {
    const body = await readBody(req);
    const task = await createTask(user, body);
    return sendJson(res, 200, { task: publicTask(task), serverNow: Date.now() });
  }
  if (pathname === '/api/task' && method === 'GET') {
    const id = lastTaskByUser.get(user.id);
    return sendJson(res, 200, {
      task: id ? publicTask(tasks.get(id)) : null,
      serverNow: Date.now(),
    });
  }
  if (pathname === '/api/task/cancel' && method === 'POST') {
    const id = lastTaskByUser.get(user.id);
    const task = id ? tasks.get(id) : null;
    if (!task || task.state !== 'armed') throw new AppError(400, '没有可取消的定时任务');
    clearTimer(task);
    task.state = 'cancelled';
    task.cookie = '';
    task.message = '已取消，预填内容仍保留';
    logEvent(task, 'info', task.message);
    return sendJson(res, 200, { task: publicTask(task), serverNow: Date.now() });
  }
  if (pathname === '/api/task/reset' && method === 'POST') {
    const id = lastTaskByUser.get(user.id);
    const task = id ? tasks.get(id) : null;
    if (!task) return sendJson(res, 200, { ok: true });
    if (task.state === 'armed' || task.state === 'sending') {
      throw new AppError(409, '任务仍在进行中，不能重置');
    }
    tasks.delete(task.id);
    lastTaskByUser.delete(user.id);
    return sendJson(res, 200, { ok: true });
  }

  throw new AppError(404, '接口不存在');
}

function maskCookie(cookie) {
  const pairs = String(cookie || '').split(';').map((s) => s.trim()).filter(Boolean);
  return pairs
    .map((pair) => {
      const idx = pair.indexOf('=');
      const name = idx > 0 ? pair.slice(0, idx) : 'cookie';
      return `${name}=***`;
    })
    .join('; ');
}

// ---------------------------------------------------------------------------
// 静态资源
// ---------------------------------------------------------------------------

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
};

function serveStatic(req, res, pathname) {
  let rel;
  try {
    rel = decodeURIComponent(pathname);
  } catch (_) {
    res.writeHead(400);
    return res.end('Bad Request');
  }
  if (rel === '/') rel = '/index.html';
  const file = path.normalize(path.join(PUBLIC_DIR, rel));
  if (file !== PUBLIC_DIR && !file.startsWith(PUBLIC_DIR + path.sep)) {
    res.writeHead(404);
    return res.end('Not Found');
  }
  fs.readFile(file, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Not Found');
    }
    res.writeHead(200, {
      'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream',
      'Cache-Control': 'no-cache',
    });
    res.end(data);
  });
}

// ---------------------------------------------------------------------------
// HTTP 服务
// ---------------------------------------------------------------------------

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;
  const method = req.method || 'GET';

  if (pathname === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    return res.end('ok');
  }

  if (pathname.startsWith('/api/')) {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'same-origin');
    try {
      await handleApi(req, res, pathname, method);
    } catch (err) {
      const status = err instanceof AppError ? err.status : 500;
      const message = err instanceof AppError ? err.message : '服务器内部错误';
      if (!(err instanceof AppError)) console.error('[api]', pathname, err);
      if (!res.headersSent) sendJson(res, status, { error: message });
    }
    return;
  }

  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  );
  serveStatic(req, res, pathname);
});

loadDb();
server.listen(PORT, HOST, () => {
  console.log(`WPS 表单抢提交助手已启动：http://${HOST}:${PORT}`);
});
