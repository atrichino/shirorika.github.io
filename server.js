const express      = require('express');
const multer       = require('multer');
const fs           = require('fs');
const path         = require('path');
const crypto       = require('crypto');
const sanitizeHtml = require('sanitize-html');

const app           = express();
const PORT          = 3000;
const BASE          = __dirname;
const COMMENTS      = path.join(BASE, 'comments');
const UPLOAD        = path.join(COMMENTS, 'uploads');
const CSV_FILE      = path.join(COMMENTS, 'comments.csv');
const REPLIES_JSON  = path.join(COMMENTS, 'replies.json');
const ARTICLES_JSON = path.join(COMMENTS, 'articles.json');
const ARTICLE_REPLIES_JSON = path.join(COMMENTS, 'article-replies.json');
const PUBLIC_DIR    = path.join(BASE, 'public');
const PROTECTED_DIR = path.join(BASE, 'protected');

/* ============ 管理员认证配置 ============ */
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';
const COOKIE_NAME    = 'admin_token';
const TOKEN_TTL      = 2 * 60 * 60 * 1000;
const SECRET         = process.env.COOKIE_SECRET || 'please-change-this-to-a-long-random-secret';

const PROTECTED_PREFIXES = [
  '/comments/comments.csv',
  '/protected',
];

/* ============ 目录初始化 ============ */
fs.mkdirSync(UPLOAD, { recursive: true });
fs.mkdirSync(PUBLIC_DIR, { recursive: true });
fs.mkdirSync(PROTECTED_DIR, { recursive: true });
if (!fs.existsSync(CSV_FILE)) {
  fs.writeFileSync(CSV_FILE, '\uFEFF"id","nickname","message","avatar","image","time"\n', 'utf8');
}
if (!fs.existsSync(REPLIES_JSON)) fs.writeFileSync(REPLIES_JSON, '[]', 'utf8');
if (!fs.existsSync(ARTICLES_JSON)) fs.writeFileSync(ARTICLES_JSON, '[]', 'utf8');
if (!fs.existsSync(ARTICLE_REPLIES_JSON)) fs.writeFileSync(ARTICLE_REPLIES_JSON, '[]', 'utf8');

/* ============================================================
 *  输入清洗工具
 * ============================================================ */
function sanitizeText(input, maxLen) {
  let s = String(input ?? '')
    .replace(/\r\n?/g, '\n')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .trim();
  if (maxLen && [...s].length > maxLen) s = [...s].slice(0, maxLen).join('');
  return s;
}
function csvEscape(v) {
  const s = String(v ?? '');
  return '"' + s.replace(/"/g, '""') + '"';
}
function neutralizeFormula(s) {
  const str = String(s ?? '');
  return /^[=+\-@\t\r]/.test(str) ? "'" + str : str;
}
function stripFormulaGuard(s) {
  return /^'[=+\-@\t\r]/.test(s) ? s.slice(1) : s;
}
function cleanNickname(raw) {
  let s = sanitizeText(raw, 20);
  if (s === '') return '匿名用户';
  s = s.replace(/[<>`\\]/g, '');
  return s || '匿名用户';
}
function cleanMessage(raw) {
  let s = sanitizeText(raw, 500);
  s = s.replace(/<\/?[a-zA-Z][^>]*>/g, '');
  s = s.replace(/javascript\s*:/gi, '');
  s = s.replace(/on\w+\s*=/gi, '');
  return s.trim();
}
const ALLOWED_EXT       = new Set(['.jpg', '.jpeg', '.png', '.gif', '.webp']);
const ALLOWED_VIDEO_EXT = new Set(['.mp4', '.webm', '.ogg', '.ogv', '.mov', '.m4v']);
function safeExt(originalName) {
  const ext = path.extname(originalName || '').toLowerCase();
  return ALLOWED_EXT.has(ext) ? ext : '.bin';
}
function safeVideoExt(originalName) {
  const ext = path.extname(originalName || '').toLowerCase();
  return ALLOWED_VIDEO_EXT.has(ext) ? ext : '.bin';
}
function isRealImage(filePath) {
  try {
    const fd = fs.openSync(filePath, 'r');
    const buf = Buffer.alloc(12);
    fs.readSync(fd, buf, 0, 12, 0);
    fs.closeSync(fd);
    if (buf[0] === 0xFF && buf[1] === 0xD8 && buf[2] === 0xFF) return true;
    if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4E && buf[3] === 0x47) return true;
    if (buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x38) return true;
    if (buf[0] === 0x52 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x46 &&
        buf[8] === 0x57 && buf[9] === 0x45 && buf[10] === 0x42 && buf[11] === 0x50) return true;
    return false;
  } catch { return false; }
}
function isRealVideo(filePath) {
  try {
    const fd = fs.openSync(filePath, 'r');
    const buf = Buffer.alloc(12);
    fs.readSync(fd, buf, 0, 12, 0);
    fs.closeSync(fd);
    if (buf[4] === 0x66 && buf[5] === 0x74 && buf[6] === 0x79 && buf[7] === 0x70) return true; // mp4/mov
    if (buf[0] === 0x1A && buf[1] === 0x45 && buf[2] === 0xDF && buf[3] === 0xA3) return true; // webm/mkv
    if (buf[0] === 0x4F && buf[1] === 0x67 && buf[2] === 0x67 && buf[3] === 0x53) return true; // ogg
    return false;
  } catch { return false; }
}
function escHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

/* ============================================================
 *  CSV 状态机解析
 * ============================================================ */
function parseCsv(text) {
  if (text.charCodeAt(0) === 0xFEFF) text = text.slice(1);
  const rows = [];
  let row = [], field = '', inQuotes = false, i = 0;
  const len = text.length;
  while (i < len) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') { field += '"'; i += 2; }
        else { inQuotes = false; i++; }
      } else { field += ch; i++; }
      continue;
    }
    if (ch === '"') { inQuotes = true; i++; }
    else if (ch === ',') { row.push(field); field = ''; i++; }
    else if (ch === '\r' || ch === '\n') {
      if (ch === '\r' && text[i + 1] === '\n') i += 2; else i++;
      row.push(field); field = ''; rows.push(row); row = [];
    } else { field += ch; i++; }
  }
  if (field !== '' || row.length > 0) { row.push(field); rows.push(row); }
  return rows;
}

/* ============================================================
 *  Multer 配置
 * ============================================================ */
const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOAD),
  filename: (_req, file, cb) => {
    const ext  = safeExt(file.originalname);
    const name = `${file.fieldname}_${Date.now()}_${crypto.randomBytes(6).toString('hex')}${ext}`;
    cb(null, name);
  }
});
const videoStorage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOAD),
  filename: (_req, file, cb) => {
    const ext  = safeVideoExt(file.originalname);
    const name = `video_${Date.now()}_${crypto.randomBytes(6).toString('hex')}${ext}`;
    cb(null, name);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024, files: 2 },
  fileFilter: (_req, file, cb) => {
    cb(null, true);
  }
});
const articleImgUpload = multer({
  storage,
  limits: { fileSize: 10 * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, cb) => {
    cb(null, true);
  }
});
const replyUpload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, UPLOAD),
    filename: (_req, file, cb) => {
      if (file.fieldname === 'video') {
        const ext = safeVideoExt(file.originalname);
        cb(null, `video_${Date.now()}_${crypto.randomBytes(6).toString('hex')}${ext}`);
      } else {
        const ext = safeExt(file.originalname);
        cb(null, `image_${Date.now()}_${crypto.randomBytes(6).toString('hex')}${ext}`);
      }
    }
  }),
  limits: { fileSize: 50 * 1024 * 1024, files: 10 },
  fileFilter: (_req, file, cb) => {
    if (file.fieldname === 'image') {
      if (!/^image\//.test(file.mimetype)) return cb(new Error('图片格式错误'));
      return cb(null, true);
    }
    if (file.fieldname === 'video') {
      if (safeVideoExt(file.originalname) === '.bin') {
        return cb(new Error('视频仅支持 mp4 / webm / ogg / mov / m4v'));
      }
      return cb(null, true);
    }
    cb(new Error('未知的上传字段'));
  }
});
function multerJson(uploadMiddleware) {
  return (req, res, next) => {
    uploadMiddleware(req, res, (err) => {
      if (err) {
        console.error('[multer]', err.message);
        return res.status(400).json({ error: err.message || '文件上传失败' });
      }
      next();
    });
  };
}

/* ============================================================
 *  Cookie / Token
 * ============================================================ */
function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach(pair => {
    const idx = pair.indexOf('=');
    if (idx > -1) out[pair.slice(0, idx).trim()] = decodeURIComponent(pair.slice(idx + 1).trim());
  });
  return out;
}
function signPayload(p) { return crypto.createHmac('sha256', SECRET).update(p).digest('hex'); }
function createToken() { const p = String(Date.now()); return p + '.' + signPayload(p); }
function verifyToken(token) {
  if (!token) return false;
  const idx = token.indexOf('.');
  if (idx < 1) return false;
  const payload = token.slice(0, idx), sig = token.slice(idx + 1);
  const expected = signPayload(payload);
  if (sig.length !== expected.length) return false;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return false;
  const ts = parseInt(payload, 10);
  return Number.isFinite(ts) && Date.now() - ts <= TOKEN_TTL;
}
function setAuthCookie(res) {
  res.setHeader('Set-Cookie',
    `${COOKIE_NAME}=${encodeURIComponent(createToken())}; HttpOnly; Path=/; Max-Age=${TOKEN_TTL / 1000}; SameSite=Lax`);
}
function clearAuthCookie(res) {
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax`);
}

/* ============ 认证中间件 ============ */
function isProtectedPath(p) {
  const lower = decodeURIComponent(p).toLowerCase();
  return PROTECTED_PREFIXES.some(pre => {
    const lp = pre.toLowerCase();
    return lower === lp || lower.startsWith(lp + '/');
  });
}
function requireAdmin(req, res, next) {
  if (verifyToken(parseCookies(req)[COOKIE_NAME])) return next();
  if (req.method === 'GET' && req.accepts('html')) {
    return res.redirect('/admin/login?redirect=' + encodeURIComponent(req.originalUrl));
  }
  res.status(401).json({ error: '需要管理员权限，请先登录' });
}
app.use((req, res, next) => {
  if (isProtectedPath(req.path)) return requireAdmin(req, res, next);
  next();
});

/* ============ 登录 / 登出 ============ */
app.get('/admin/login', (_req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, 'admin-login.html'));
});
app.post('/admin/login', express.json(), (req, res) => {
  const { password, redirect } = req.body || {};
  const a = Buffer.from(String(password || ''));
  const b = Buffer.from(ADMIN_PASSWORD);
  const ok = a.length === b.length && crypto.timingSafeEqual(a, b);
  if (!ok) return res.status(401).json({ error: '密码错误' });
  setAuthCookie(res);
  const safe = (typeof redirect === 'string' && redirect.startsWith('/') && !redirect.startsWith('//'))
    ? redirect : '/';
  res.json({ ok: true, redirect: safe });
});
app.get('/admin/logout', (_req, res) => { clearAuthCookie(res); res.redirect('/'); });

/* ============ 静态资源 ============ */
app.use(express.static(PUBLIC_DIR));
app.use('/comments/uploads', express.static(UPLOAD));
app.get('/comments/comments.csv', (_req, res) => res.download(CSV_FILE, 'comments.csv'));
app.use('/protected', express.static(PROTECTED_DIR));

/* ============ 限流 ============ */
const rateMap = new Map();
function rateLimit(key, max, windowMs) {
  const now = Date.now();
  const arr = (rateMap.get(key) || []).filter(t => now - t < windowMs);
  if (arr.length >= max) return false;
  arr.push(now);
  rateMap.set(key, arr);
  return true;
}

/* ============================================================
 *  留言 / 回复 API
 * ============================================================ */
function readReplies() {
  try { return JSON.parse(fs.readFileSync(REPLIES_JSON, 'utf8')); }
  catch { return []; }
}
function writeReplies(list) {
  fs.writeFileSync(REPLIES_JSON, JSON.stringify(list, null, 2), 'utf8');
}

app.get('/api/comments', (_req, res) => {
  try {
    const rows = parseCsv(fs.readFileSync(CSV_FILE, 'utf8'));
    const comments = [];
    for (let r = 1; r < rows.length; r++) {
      const f = rows[r];
      if (!f || f.length < 6) continue;
      const id = (f[0] || '').trim(), nickname = f[1] || '', message = f[2] || '';
      if (id === '' && nickname.trim() === '' && message.trim() === '') continue;
      comments.push({
        id,
        nickname: stripFormulaGuard(nickname),
        message:  stripFormulaGuard(message),
        avatar:   f[3] || '',
        image:    f[4] || '',
        time:     f[5] || '',
        replies:  []
      });
    }
    const byId = new Map(comments.map(c => [c.id, c]));
    for (const r of readReplies()) {
      const target = byId.get(r.commentId);
      if (target) target.replies.push(r);
    }
    for (const c of comments) c.replies.sort((a, b) => (a.ts || 0) - (b.ts || 0));
    res.json(comments.reverse());
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/comments',
  (req, res, next) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    if (!rateLimit('post:' + ip, 5, 60 * 1000)) {
      return res.status(429).json({ error: '提交太频繁，请稍后再试' });
    }
    next();
  },
  multerJson(upload.fields([{ name: 'avatar', maxCount: 1 }, { name: 'image', maxCount: 1 },{ name: 'video',  maxCount: 1 }])),
  (req, res) => {
    try {
      const nickname = cleanNickname(req.body.nickname);
      const message  = cleanMessage(req.body.message);
      if (message === '') return res.status(400).json({ error: '留言内容不能为空' });

      const avatarFile = req.files?.avatar?.[0];
      const imageFile  = req.files?.image?.[0];

      if (avatarFile && avatarFile.size > 2 * 1024 * 1024) {
        fs.unlinkSync(avatarFile.path);
        if (imageFile) fs.unlinkSync(imageFile.path);
        return res.status(400).json({ error: '头像不能超过2MB' });
      }
      for (const f of [avatarFile, imageFile].filter(Boolean)) {
        if (!isRealImage(f.path)) {
          fs.unlinkSync(f.path);
          return res.status(400).json({ error: '上传的文件不是有效图片' });
        }
      }

      const avatar = avatarFile ? 'uploads/' + path.basename(avatarFile.filename) : '';
      const image  = imageFile  ? 'uploads/' + path.basename(imageFile.filename)  : '';
      const id     = crypto.randomBytes(6).toString('hex');
      const time   = new Date().toLocaleString('zh-CN', { hour12: false });

      const line = [id, neutralizeFormula(nickname), neutralizeFormula(message), avatar, image, time]
        .map(csvEscape).join(',') + '\n';
      fs.appendFileSync(CSV_FILE, line, 'utf8');

      res.json({ ok: true });
    } catch (e) {
      res.status(500).json({ error: e.message });
    }
  }
);

app.post('/api/replies',
  (req, res, next) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    if (!rateLimit('reply:' + ip, 10, 60 * 1000)) {
      return res.status(429).json({ error: '回复太频繁，请稍后再试' });
    }
    next();
  },
  express.json({ limit: '64kb' }),
  (req, res) => {
    try {
      const commentId = sanitizeText(req.body.commentId, 64);
      const nickname  = cleanNickname(req.body.nickname);
      const message   = cleanMessage(req.body.message);
      if (!commentId) return res.status(400).json({ error: '缺少留言 ID' });
      if (message === '') return res.status(400).json({ error: '回复内容不能为空' });
      if ([...message].length > 300) return res.status(400).json({ error: '回复不能超过300字' });

      const rows = parseCsv(fs.readFileSync(CSV_FILE, 'utf8'));
      let exists = false;
      for (let r = 1; r < rows.length; r++) {
        if (rows[r] && rows[r][0] === commentId) { exists = true; break; }
      }
      if (!exists) return res.status(404).json({ error: '留言不存在' });

      const reply = {
        id: crypto.randomBytes(6).toString('hex'),
        commentId,
        nickname,
        message,
        time: new Date().toLocaleString('zh-CN', { hour12: false }),
        ts: Date.now()
      };
      const list = readReplies();
      list.push(reply);
      writeReplies(list);

      res.json({ ok: true, reply });
    } catch (e) {
      res.status(500).json({ error: e.message });
    }
  }
);

/* ============================================================
 *  文章评论 API
 * ============================================================ */
function readArticleReplies() {
  try { return JSON.parse(fs.readFileSync(ARTICLE_REPLIES_JSON, 'utf8')); }
  catch { return []; }
}
function writeArticleReplies(list) {
  fs.writeFileSync(ARTICLE_REPLIES_JSON, JSON.stringify(list, null, 2), 'utf8');
}

app.get('/api/article-replies/:articleId', (req, res) => {
  const id = parseInt(req.params.articleId, 10);
  if (!Number.isFinite(id)) return res.status(400).json({ error: '无效的文章ID' });
  const list = readArticleReplies()
    .filter(r => r.articleId === id)
    .sort((a, b) => (a.ts || 0) - (b.ts || 0));
  res.json(list);
});

app.post('/api/article-replies',
  (req, res, next) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    if (!rateLimit('art-reply:' + ip, 10, 60 * 1000)) {
      return res.status(429).json({ error: '评论太频繁，请稍后再试' });
    }
    next();
  },
  multerJson(replyUpload.fields([
    { name: 'image', maxCount: 9 },
    { name: 'video', maxCount: 1 },
    { name: 'video', maxCount: 1 }
  ])),
  (req, res) => {
    const uploaded = [];
    const cleanup = () => {
      uploaded.forEach(f => { try { fs.unlinkSync(f); } catch {} });
    };
    try {
      const articleId = parseInt(req.body.articleId, 10);
      if (!Number.isFinite(articleId)) { cleanup(); return res.status(400).json({ error: '无效的文章ID' }); }

      const articleFile = path.join(PUBLIC_DIR, `pap${articleId}.html`);
      if (!fs.existsSync(articleFile)) { cleanup(); return res.status(404).json({ error: '文章不存在' }); }

      const nickname = cleanNickname(req.body.nickname);
      const message  = cleanMessage(req.body.message);
      if (message === '') { cleanup(); return res.status(400).json({ error: '评论内容不能为空' }); }
      if ([...message].length > 300) { cleanup(); return res.status(400).json({ error: '评论不能超过300字' }); }

      const imageFiles = req.files?.image || [];
      const videoFile  = req.files?.video?.[0];
      imageFiles.forEach(f => uploaded.push(f.path));
      if (videoFile) uploaded.push(videoFile.path);

      const images = [];
      for (const f of imageFiles) {
        if (f.size > 5 * 1024 * 1024) {
          cleanup(); return res.status(400).json({ error: '单张图片不能超过5MB' });
        }
        if (!isRealImage(f.path)) {
          cleanup(); return res.status(400).json({ error: '不是有效的图片' });
        }
        images.push('uploads/' + path.basename(f.filename));
      }

      let video = '';
      if (videoFile) {
        if (videoFile.size > 50 * 1024 * 1024) {
          cleanup(); return res.status(400).json({ error: '视频不能超过50MB' });
        }
        if (!isRealVideo(videoFile.path)) {
          cleanup(); return res.status(400).json({ error: '不是有效的视频文件' });
        }
        video = 'uploads/' + path.basename(videoFile.filename);
      }

      const reply = {
        id: crypto.randomBytes(6).toString('hex'),
        articleId,
        nickname,
        message,
        image:  images[0] || '',
        images,
        video,
        time: new Date().toLocaleString('zh-CN', { hour12: false }),
        ts: Date.now()
      };
      const list = readArticleReplies();
      list.push(reply);
      writeArticleReplies(list);

      res.json({ ok: true, reply });
    } catch (e) {
      cleanup();
      res.status(500).json({ error: e.message });
    }
  }
);

/* ============================================================
 *  文章工具函数
 * ============================================================ */
function readArticles() {
  try { return JSON.parse(fs.readFileSync(ARTICLES_JSON, 'utf8')); }
  catch { return []; }
}
function writeArticles(list) {
  fs.writeFileSync(ARTICLES_JSON, JSON.stringify(list, null, 2), 'utf8');
}
function nextArticleId() {
  let max = 0;
  for (const a of readArticles()) if (a.id > max) max = a.id;
  try {
    for (const f of fs.readdirSync(PUBLIC_DIR)) {
      const m = /^pap(\d+)\.html$/.exec(f);
      if (m) max = Math.max(max, parseInt(m[1], 10));
    }
  } catch {}
  return max + 1;
}

function buildArticleHtml({ id, title, content, time, author, isHtml = false }) {
  const safeTitle   = escHtml(title);
  const safeContent = isHtml ? content : escHtml(content);
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>${safeTitle}</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body {
    font-family: "Segoe UI", "Microsoft YaHei", system-ui, sans-serif;
    color: #fff; min-height: 100vh; padding: 40px 20px 80px;
    background: #3e3e3e url('https://www.dmoe.cc/random.php') center / cover no-repeat fixed;
  }
  .bg-overlay {
    position: fixed; inset: 0; z-index: 0; pointer-events: none;
    background: linear-gradient(160deg, rgba(35,18,70,.82), rgba(10,5,25,.78));
  }
  .container { position: relative; z-index: 1; max-width: 820px; margin: 0 auto; }
  .topbar {
    display: flex; align-items: center; justify-content: space-between;
    gap: 12px; margin-bottom: 26px; flex-wrap: wrap;
  }
  .back {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 10px 16px; border-radius: 10px;
    background: rgba(255,255,255,.12); border: 1px solid rgba(255,255,255,.25);
    color: #fff; text-decoration: none; font-size: 14px;
    transition: background .2s, transform .2s;
  }
  .back:hover { background: rgba(255,255,255,.22); transform: translateY(-1px); }
  .badge {
    font-size: 13px; opacity: .6; padding: 6px 12px;
    border-radius: 999px; background: rgba(255,255,255,.08);
  }
  .article {
    background: rgba(255,255,255,.08); border: 1px solid rgba(255,255,255,.15);
    border-radius: 20px; padding: 36px 32px; backdrop-filter: blur(12px); margin-bottom: 28px;
  }
  h1 { font-size: 28px; line-height: 1.4; margin-bottom: 10px; word-break: break-word; }
  .meta {
    font-size: 13px; opacity: .6; margin-bottom: 26px; padding-bottom: 20px;
    border-bottom: 1px solid rgba(255,255,255,.12);
  }
  .content {
    font-size: 15px; line-height: 1.9; word-break: break-word;
    overflow-wrap: anywhere; white-space: pre-wrap;
  }
  .content.rich { white-space: normal; }
  .content.rich p { margin: 10px 0; }
  .content.rich div { margin: 0 0 8px; }
  .content.rich h1, .content.rich h2, .content.rich h3,
  .content.rich h4, .content.rich h5, .content.rich h6 {
    margin: 22px 0 10px; line-height: 1.5;
  }
  .content.rich h1 { font-size: 24px; }
  .content.rich h2 { font-size: 20px; }
  .content.rich h3 { font-size: 17px; }
  .content.rich img { max-width: 100%; height: auto; border-radius: 10px; margin: 14px 0; display: block; }
  .content.rich ul, .content.rich ol { padding-left: 26px; margin: 10px 0; }
  .content.rich li { margin: 4px 0; line-height: 1.8; }
  .content.rich blockquote {
    border-left: 3px solid #a78bfa; padding: 6px 14px; margin: 12px 0;
    background: rgba(167,139,250,.1); border-radius: 4px;
  }
  .content.rich table { border-collapse: collapse; margin: 14px 0; max-width: 100%; }
  .content.rich th, .content.rich td {
    border: 1px solid rgba(255,255,255,.2); padding: 8px 12px; text-align: left;
  }
  .content.rich th { background: rgba(255,255,255,.08); }
  .content.rich a { color: #c4b5fd; }
  .content.rich pre {
    background: rgba(0,0,0,.35); padding: 12px 16px; border-radius: 8px;
    overflow-x: auto; margin: 12px 0;
  }
  .content.rich code {
    background: rgba(0,0,0,.3); padding: 1px 6px; border-radius: 4px; font-size: 13px;
  }
  /* 评论区 */
  .replies-panel {
    background: rgba(255,255,255,.08); border: 1px solid rgba(255,255,255,.15);
    border-radius: 20px; padding: 28px 24px; backdrop-filter: blur(12px); margin-bottom: 28px;
  }
  .panel-head {
    display: flex; align-items: baseline; justify-content: space-between;
    gap: 12px; margin-bottom: 18px; flex-wrap: wrap;
  }
  .panel-head h2 { font-size: 20px; }
  .panel-head .count { font-size: 13px; opacity: .6; }
  #reply-status { margin-bottom: 12px; }
  .alert {
    padding: 12px 16px; border-radius: 10px; font-size: 14px; line-height: 1.5;
  }
  .alert.error   { background: rgba(220,38,38,.2);  border: 1px solid rgba(248,113,113,.55); color: #fecaca; }
  .alert.success { background: rgba(22,163,74,.2);  border: 1px solid rgba(74,222,128,.55);  color: #bbf7d0; }
  .reply-list { display: flex; flex-direction: column; gap: 12px; margin-bottom: 22px; }
  .reply-item {
    display: flex; gap: 12px; padding: 14px;
    background: rgba(255,255,255,.06); border: 1px solid rgba(255,255,255,.1); border-radius: 12px;
  }
  .avatar { width: 40px; height: 40px; border-radius: 50%; object-fit: cover; flex-shrink: 0; }
  .avatar-ph {
    display: flex; align-items: center; justify-content: center;
    font-weight: 700; font-size: 16px; color: #fff; flex-shrink: 0;
  }
  .reply-body { flex: 1; min-width: 0; }
  .reply-head { display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap; }
  .reply-name { font-size: 14px; font-weight: 600; }
  .reply-time { font-size: 11px; opacity: .55; }
  .reply-msg {
    margin-top: 5px; font-size: 13px; line-height: 1.7;
    word-break: break-word; white-space: pre-wrap;
  }
  .photo {
    display: block; margin-top: 10px; max-width: 100%; max-height: 300px;
    border-radius: 10px; cursor: zoom-in;
  }
  .video {
    display: block; margin-top: 10px; max-width: 100%; max-height: 400px;
    border-radius: 10px; background: #000;
  }
  .reply-form-wrap { display: flex; flex-direction: column; gap: 12px; }
  .reply-form-wrap input, .reply-form-wrap textarea {
    width: 100%; padding: 12px 14px; border-radius: 10px;
    border: 1px solid rgba(255,255,255,.25); background: rgba(0,0,0,.28);
    color: #fff; font-size: 14px; font-family: inherit; outline: none;
    transition: border-color .2s, box-shadow .2s;
  }
  .reply-form-wrap input::placeholder, .reply-form-wrap textarea::placeholder { color: rgba(255,255,255,.4); }
  .reply-form-wrap input:focus, .reply-form-wrap textarea:focus {
    border-color: #a78bfa; box-shadow: 0 0 0 3px rgba(167,139,250,.25);
  }
  .reply-form-wrap textarea { resize: vertical; min-height: 88px; line-height: 1.6; }
  .reply-actions-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .upload-label { display: inline-flex; cursor: pointer; }
  .upload-label input[type="file"] { display: none; }
  .upload-btn {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 10px 14px; border-radius: 10px;
    border: 1px dashed rgba(255,255,255,.32); background: rgba(255,255,255,.08);
    font-size: 13px; cursor: pointer; transition: border-color .2s, background .2s;
  }
  .upload-btn:hover { border-color: #a78bfa; background: rgba(167,139,250,.15); }
  .preview-imgs {
    display: none; flex-wrap: wrap; gap: 6px; width: 100%;
  }
  .preview-imgs.show { display: flex; }
  .preview-imgs img {
    width: 52px; height: 52px; object-fit: cover;
    border-radius: 6px; border: 1px solid rgba(255,255,255,.2);
  }
  .preview-video {
    display: none; max-height: 90px; max-width: 160px;
    border-radius: 8px; background: #000;
  }
  .preview-video.show { display: block; }
  #reply-submit {
    margin-left: auto; padding: 12px 20px; border: none; border-radius: 10px;
    background: linear-gradient(135deg, #8b5cf6, #6d28d9); color: #fff;
    font-size: 14px; font-weight: 600; font-family: inherit;
    cursor: pointer; transition: transform .2s, filter .2s, box-shadow .2s;
  }
  #reply-submit:hover { transform: translateY(-2px); box-shadow: 0 10px 22px rgba(109,40,217,.45); }
  #reply-submit:active { transform: translateY(0); filter: brightness(.92); }
  #reply-submit:disabled { opacity: .6; cursor: wait; transform: none; }
  .empty { text-align: center; padding: 24px 0; font-size: 14px; opacity: .55; }
  .footer { margin-top: 4px; text-align: center; }
  .footer a {
    color: rgba(255,255,255,.6); font-size: 13px;
    text-decoration: none; border-bottom: 1px dashed rgba(255,255,255,.35);
  }
  .footer a:hover { color: #fff; border-bottom-color: #fff; }
  @media (max-width: 560px) {
    .article { padding: 26px 20px; }
    h1 { font-size: 22px; }
    .replies-panel { padding: 22px 16px; }
    #reply-submit { margin-left: 0; width: 100%; }
  }
</style>
</head>
<body>
<div class="bg-overlay"></div>
<main class="container">
  <div class="topbar">
    <a class="back" href="/">← 返回首页</a>
    <span class="badge">第 ${id} 篇</span>
  </div>
  <article class="article">
    <h1>${safeTitle}</h1>
    <div class="meta">${author ? '作者：' + escHtml(author) + ' · ' : ''}${escHtml(time)}</div>
    <div class="content${isHtml ? ' rich' : ''}">${safeContent}</div>
  </article>

  <section class="replies-panel">
    <div class="panel-head">
      <h2>💬 评论</h2>
      <span class="count" id="reply-count">加载中…</span>
    </div>
    <div id="reply-status"></div>
    <div id="reply-list" class="reply-list">
      <p class="empty">正在加载…</p>
    </div>

    <form id="reply-form" class="reply-form-wrap">
      <input type="text" id="reply-nickname" maxlength="20" placeholder="昵称（不填则匿名）">
      <textarea id="reply-message" maxlength="300" required placeholder="写下你的评论…（最多 300 字，支持换行）"></textarea>
      <div class="reply-actions-row">
        <label class="upload-label">
          <input type="file" id="reply-image" accept="image/*" multiple>
          <span class="upload-btn">🖼️ 添加图片（最多9张）</span>
        </label>
        <div id="reply-image-preview" class="preview-imgs"></div>
        <label class="upload-label">
          <input type="file" id="reply-video" accept="video/mp4,video/webm,video/ogg,video/quicktime,video/x-m4v">
          <span class="upload-btn">🎬 添加视频</span>
        </label>
        <video id="reply-video-preview" class="preview-video" muted playsinline></video>
        <button type="submit" id="reply-submit">发送评论</button>
      </div>
    </form>
  </section>

  <div class="footer"><a href="/">返回留言墙首页</a></div>
</main>

<script>
(function(){
  var ARTICLE_ID = ${id};
  var replyListEl  = document.getElementById('reply-list');
  var replyCountEl = document.getElementById('reply-count');
  var statusEl     = document.getElementById('reply-status');
  var formEl       = document.getElementById('reply-form');
  var nicknameEl   = document.getElementById('reply-nickname');
  var messageEl    = document.getElementById('reply-message');
  var imageEl      = document.getElementById('reply-image');
  var imagePrevEl  = document.getElementById('reply-image-preview');
  var videoEl      = document.getElementById('reply-video');
  var videoPrevEl  = document.getElementById('reply-video-preview');
  var submitEl     = document.getElementById('reply-submit');
  var imgPreviewUrls = [], vidPreviewUrl = null;

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){
      return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];
    });
  }
  function safeImage(p) {
    if (!p) return '';
    if (!/^uploads\\/[A-Za-z0-9_\\-]+\\.(jpg|jpeg|png|gif|webp)$/i.test(p)) return '';
    return '/comments/' + p;
  }
  function safeVideo(p) {
    if (!p) return '';
    if (!/^uploads\\/[A-Za-z0-9_\\-]+\\.(mp4|webm|ogg|ogv|mov|m4v)$/i.test(p)) return '';
    return '/comments/' + p;
  }
  function showStatus(type, text) {
    if (!statusEl) return;
    statusEl.innerHTML = text ? '<div class="alert ' + type + '">' + esc(text) + '</div>' : '';
    if (text) {
      clearTimeout(showStatus._t);
      showStatus._t = setTimeout(function(){ statusEl.innerHTML = ''; }, 5000);
    }
  }
  function renderReplies(list) {
    replyCountEl.textContent = '共 ' + list.length + ' 条评论';
    if (!list.length) {
      replyListEl.innerHTML = '<p class="empty">还没有评论，来抢个沙发吧～</p>';
      return;
    }
    replyListEl.innerHTML = list.map(function(r){
      var initial = (r.nickname || '?').charAt(0);
      var digits  = String(r.id).replace(/\\D/g, '').slice(-4) || '0';
      var hue     = (parseInt(digits, 10) * 37) % 360;
      var avatar  = '<span class="avatar avatar-ph" style="background:hsl(' + hue + ',62%,52%);">' + esc(initial) + '</span>';

      var images = Array.isArray(r.images) && r.images.length
        ? r.images
        : (r.image ? [r.image] : []);
      var photoHtml = images.map(function(p){
        var url = safeImage(p);
        return url ? '<img class="photo" src="' + esc(url) + '" alt="评论图片" loading="lazy">' : '';
      }).join('');

      var video   = safeVideo(r.video);
      var videoHtml = video
        ? '<video class="video" controls preload="metadata" src="' + esc(video) + '"></video>'
        : '';

      return '<article class="reply-item">' +
        avatar +
        '<div class="reply-body">' +
          '<div class="reply-head">' +
            '<span class="reply-name">' + esc(r.nickname) + '</span>' +
            '<time class="reply-time">' + esc(r.time) + '</time>' +
          '</div>' +
          '<p class="reply-msg">' + esc(r.message) + '</p>' +
          photoHtml + videoHtml +
        '</div>' +
      '</article>';
    }).join('');

    replyListEl.querySelectorAll('.photo').forEach(function(img){
      img.addEventListener('click', function(){ window.open(img.src, '_blank', 'noopener'); });
    });
  }
  function loadReplies() {
    fetch('/api/article-replies/' + ARTICLE_ID)
      .then(function(r){ return r.json(); })
      .then(function(list){
        if (!Array.isArray(list)) throw new Error(list.error || '加载失败');
        renderReplies(list);
      })
      .catch(function(err){
        replyCountEl.textContent = '加载失败';
        replyListEl.innerHTML = '<p class="empty">❌ ' + esc(err.message) + '</p>';
      });
  }
  imageEl.addEventListener('change', function(){
    imgPreviewUrls.forEach(function(u){ URL.revokeObjectURL(u); });
    imgPreviewUrls = [];
    imagePrevEl.innerHTML = '';
    imagePrevEl.classList.remove('show');

    var files = Array.from(imageEl.files || []);
    if (!files.length) return;

    if (files.length > 9) {
      showStatus('error', '最多上传9张图片');
      imageEl.value = '';
      return;
    }
    files.forEach(function(f){
      if (!f.type.startsWith('image/')) return;
      var u = URL.createObjectURL(f);
      imgPreviewUrls.push(u);
      var img = document.createElement('img');
      img.src = u;
      imagePrevEl.appendChild(img);
    });
    if (imgPreviewUrls.length) imagePrevEl.classList.add('show');
  });
  videoEl.addEventListener('change', function(){
    if (vidPreviewUrl) { URL.revokeObjectURL(vidPreviewUrl); vidPreviewUrl = null; }
    var f = videoEl.files && videoEl.files[0];
    if (!f) { videoPrevEl.classList.remove('show'); videoPrevEl.removeAttribute('src'); return; }
    if (!/^video\\//.test(f.type)) { showStatus('error', '请选择视频文件'); videoEl.value = ''; return; }
    vidPreviewUrl = URL.createObjectURL(f);
    videoPrevEl.src = vidPreviewUrl;
    videoPrevEl.classList.add('show');
  });
  formEl.addEventListener('submit', function(e){
    e.preventDefault();
    var nickname = nicknameEl.value.trim();
    var message  = messageEl.value.trim();
    var imgFiles = Array.from(imageEl.files || []);
    var vidFile  = videoEl.files && videoEl.files[0];

    if (!message) return showStatus('error', '评论内容不能为空');
    if (message.length > 300) return showStatus('error', '评论不能超过300字');
    if (imgFiles.length > 9) return showStatus('error', '最多上传9张图片');
    for (var i = 0; i < imgFiles.length; i++) {
      if (imgFiles[i].size > 5 * 1024 * 1024) return showStatus('error', '单张图片不能超过5MB');
    }
    if (vidFile && vidFile.size > 50 * 1024 * 1024) return showStatus('error', '视频不能超过50MB');

    submitEl.disabled = true;
    submitEl.textContent = '发送中…';

    var fd = new FormData();
    fd.append('articleId', ARTICLE_ID);
    fd.append('nickname', nickname);
    fd.append('message', message);
    imgFiles.forEach(function(f){ fd.append('image', f); });
    if (vidFile) fd.append('video', vidFile);

    fetch('/api/article-replies', { method: 'POST', body: fd })
      .then(function(r){ return r.json().then(function(d){ return { ok: r.ok, data: d }; }); })
      .then(function(res){
        if (!res.ok) throw new Error(res.data.error || '发送失败');
        formEl.reset();
        imgPreviewUrls.forEach(function(u){ URL.revokeObjectURL(u); });
        imgPreviewUrls = [];
        if (vidPreviewUrl) { URL.revokeObjectURL(vidPreviewUrl); vidPreviewUrl = null; }
        imagePrevEl.innerHTML = '';
        imagePrevEl.classList.remove('show');
        videoPrevEl.classList.remove('show'); videoPrevEl.removeAttribute('src');
        loadReplies();
        showStatus('success', '✅ 评论成功！');
      })
      .catch(function(err){
        showStatus('error', '发送失败：' + err.message);
      })
      .then(function(){
        submitEl.disabled = false;
        submitEl.textContent = '发送评论';
      });
  });
  loadReplies();
})();
</script>
</body>
</html>`;
}

/* ============================================================
 *  文章 API
 * ============================================================ */
app.get('/api/articles', (_req, res) => {
  const list = readArticles().slice().sort((a, b) => b.id - a.id);
  res.json(list);
});

app.post('/api/articles', express.json({ limit: '50mb' }), (req, res) => {
  try {
    const title  = sanitizeText(req.body.title, 100);
    const author = sanitizeText(req.body.author, 30) || '佚名';
    const isHtml = req.body.isHtml === true;
    let content  = String(req.body.content ?? '');

    if (title === '') return res.status(400).json({ error: '标题不能为空' });
    if (content.trim() === '') return res.status(400).json({ error: '内容不能为空' });

    if (isHtml) {
      content = sanitizeHtml(content, {
        allowedTags: [
          'h1','h2','h3','h4','h5','h6',
          'p','br','strong','b','em','i','u','s','del',
          'ul','ol','li','blockquote','pre','code',
          'img','a','table','thead','tbody','tr','th','td','hr',
          'span','div','figure','figcaption'
        ],
        allowedAttributes: {
          'img': ['src','alt','width','height','style'],
          'a':   ['href','target','rel'],
          'td':  ['colspan','rowspan'],
          'th':  ['colspan','rowspan'],
        },
        allowedSchemes: ['http','https','mailto'],
        allowedStyles: {
          'img': {
            'width':        [/^\d+(?:\.\d+)?(?:px|%|em)$/],
            'display':      [/^block$/],
            'margin-left':  [/^(?:auto|0(?:px)?)$/],
            'margin-right': [/^(?:auto|0(?:px)?)$/],
          }
        },
        transformTags: {
          'img': (tagName, attribs) => {
            const src = attribs.src || '';
            const ok = /^\/comments\/uploads\/[A-Za-z0-9_\-]+\.(jpg|jpeg|png|gif|webp)$/i.test(src);
            if (!ok) return { tagName: 'img', attribs: { src: '', alt: '图片已被移除' } };
            const clean = { src, alt: attribs.alt || '' };
            if (attribs.width)  clean.width  = attribs.width;
            if (attribs.height) clean.height = attribs.height;
            if (attribs.style)  clean.style  = attribs.style;
            return { tagName: 'img', attribs: clean };
          },
          'a': (tagName, attribs) => {
            const href = attribs.href || '';
            if (!/^(https?:|mailto:|\/)/i.test(href)) return { tagName: 'span', attribs: {} };
            return { tagName: 'a', attribs: { href, target: '_blank', rel: 'noopener noreferrer' } };
          }
        }
      });
      if (content.trim() === '') {
        return res.status(400).json({ error: '内容不能为空（可能所有内容都被过滤了）' });
      }
    } else {
      content = content.replace(/\r\n?/g, '\n');
    }

    const id       = nextArticleId();
    const fileName = `pap${id}.html`;
    const filePath = path.join(PUBLIC_DIR, fileName);
    const time     = new Date().toLocaleString('zh-CN', { hour12: false });

    if (fs.existsSync(filePath)) {
      return res.status(409).json({ error: '编号冲突，请重试' });
    }

    const html = buildArticleHtml({ id, title, content, time, author, isHtml });
    fs.writeFileSync(filePath, html, 'utf8');

    const list = readArticles();
    list.push({ id, title, author, file: fileName, created_at: time });
    writeArticles(list);

    res.json({ ok: true, id, url: '/' + fileName });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

/* ============================================================
 *  文章图片上传
 * ============================================================ */
app.post('/api/upload-article-image',
  multerJson(articleImgUpload.single('image')),
  (req, res) => {
    try {
      if (!req.file) return res.status(400).json({ error: '请选择图片' });
      if (!isRealImage(req.file.path)) {
        fs.unlinkSync(req.file.path);
        return res.status(400).json({ error: '不是有效的图片文件' });
      }
      res.json({ ok: true, url: '/comments/uploads/' + path.basename(req.file.filename) });
    } catch (e) {
      res.status(500).json({ error: e.message });
    }
  }
  
);


/* ============ 启动 ============ */
app.listen(PORT, '0.0.0.0', () => {
  console.log(`\n✅ 服务器已启动`);
  console.log(`   本机:   http://localhost:${PORT}`);
  console.log(`   局域网: http://<本机IP>:${PORT}`);
  console.log(`   登录:   http://localhost:${PORT}/admin/login`);
  console.log(`   受保护: ${PROTECTED_PREFIXES.join(', ')}\n`);
});
