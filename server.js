'use strict';
/*
  صندوق تعاون طلاب المعاهد الأزهرية — الخادم
  بدون مكتبات خارجية. يحتاج Node.js 22.13 أو أحدث (يستخدم node:sqlite).
*/
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const zlib = require('node:zlib');
const { DatabaseSync } = require('node:sqlite');

const PORT = Number(process.env.PORT) || 3000;
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data', 'azhar.db');
const TOKEN_HOURS = Number(process.env.TOKEN_HOURS) || 12;
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const INDEX = path.join(__dirname, 'public', 'index.html');

const STAGES = ['الابتدائية', 'الإعدادية', 'الثانوية'];
const PAY = ['مسدد', 'غير مسدد', 'معفى'];
const AID_TYPES = ['محتاج', 'يتيم', 'مرض مزمن', 'ذوو احتياجات خاصة', 'حوادث', 'وفاة طالب', 'وفاة ولي الأمر (الأب)', 'وفاة ولي الأمر (الأم)'];
const GOVS = ['القاهرة', 'الجيزة', 'الإسكندرية', 'القليوبية', 'الشرقية', 'الدقهلية', 'الغربية', 'المنوفية', 'البحيرة', 'كفر الشيخ', 'دمياط', 'بورسعيد', 'الإسماعيلية', 'السويس', 'شمال سيناء', 'جنوب سيناء', 'الفيوم', 'بني سويف', 'المنيا', 'أسيوط', 'سوهاج', 'قنا', 'الأقصر', 'أسوان', 'البحر الأحمر', 'الوادي الجديد', 'مطروح'];

/* ---------- قاعدة البيانات ---------- */
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec('PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;');
db.exec(`
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS govs(id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS insts(id TEXT PRIMARY KEY, name TEXT NOT NULL, gov TEXT NOT NULL REFERENCES govs(id), UNIQUE(gov, name));
CREATE TABLE IF NOT EXISTS users(
  id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('general','gov','inst')), name TEXT NOT NULL DEFAULT '', gov TEXT, inst TEXT);
CREATE TABLE IF NOT EXISTS students(
  id TEXT PRIMARY KEY, inst TEXT NOT NULL REFERENCES insts(id) ON DELETE CASCADE,
  fund TEXT NOT NULL, stage TEXT NOT NULL, name TEXT NOT NULL, grade TEXT NOT NULL DEFAULT '',
  nid TEXT NOT NULL DEFAULT '', pay TEXT NOT NULL, orphan TEXT NOT NULL DEFAULT 'لا',
  phone TEXT NOT NULL DEFAULT '', sub REAL NOT NULL DEFAULT 0, UNIQUE(inst, fund));
CREATE INDEX IF NOT EXISTS students_nid ON students(nid);
CREATE TABLE IF NOT EXISTS aid(
  id TEXT PRIMARY KEY, inst TEXT NOT NULL REFERENCES insts(id) ON DELETE CASCADE,
  student TEXT NOT NULL, type TEXT NOT NULL, amount REAL NOT NULL DEFAULT 0, date TEXT NOT NULL, note TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS aid_inst ON aid(inst);
`);

const all = (sql, ...p) => db.prepare(sql).all(...p);
const get = (sql, ...p) => db.prepare(sql).get(...p);
const run = (sql, ...p) => db.prepare(sql).run(...p);
const uid = () => crypto.randomBytes(8).toString('hex');
function tx(fn) {
  db.exec('BEGIN IMMEDIATE');
  try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; }
}

/* ---------- كلمات المرور والرموز ---------- */
function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  return 'scrypt$' + salt + '$' + crypto.scryptSync(pw, salt, 32).toString('hex');
}
function checkPassword(pw, stored) {
  const parts = String(stored).split('$');
  if (parts.length !== 3) return false;
  const a = crypto.scryptSync(pw, parts[1], 32), b = Buffer.from(parts[2], 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
const DUMMY_HASH = hashPassword('dummy-password-for-timing');

let secret = get("SELECT v FROM meta WHERE k='secret'");
if (!secret) { run("INSERT INTO meta(k,v) VALUES('secret',?)", crypto.randomBytes(32).toString('hex')); secret = get("SELECT v FROM meta WHERE k='secret'"); }
const SECRET = secret.v;

const b64 = (s) => Buffer.from(s).toString('base64url');
function sign(user) {
  const p = b64(JSON.stringify({ u: user.id, e: Date.now() + TOKEN_HOURS * 3600e3, h: user.hash.slice(-10) }));
  return p + '.' + crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
}
function userFromToken(tok) {
  const [p, sig] = String(tok || '').split('.');
  if (!p || !sig) return null;
  const good = crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
  if (sig.length !== good.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good))) return null;
  let d; try { d = JSON.parse(Buffer.from(p, 'base64url').toString()); } catch (e) { return null; }
  if (!d || d.e < Date.now()) return null;
  const u = get('SELECT * FROM users WHERE id=?', d.u);
  return u && u.hash.slice(-10) === d.h ? u : null;
}
const publicUser = (u) => ({ id: u.id, username: u.username, role: u.role, name: u.name, gov: u.gov, inst: u.inst });

/* ---------- التشغيل الأول ---------- */
if (!get('SELECT 1 AS x FROM govs LIMIT 1')) {
  tx(() => GOVS.forEach((n) => run('INSERT INTO govs(id,name) VALUES(?,?)', uid(), n)));
}
if (!get("SELECT 1 AS x FROM users WHERE role='general' LIMIT 1")) {
  const pw = process.env.ADMIN_PASSWORD || crypto.randomBytes(9).toString('base64url');
  run("INSERT INTO users(id,username,hash,role,name) VALUES(?,?,?,?,?)", uid(), 'ramy', hashPassword(pw), 'general', 'رامى عبدالخالق');
  console.log('\n================ أول تشغيل ================');
  console.log('تم إنشاء حساب المدير العام');
  console.log('اسم المستخدم : ramy');
  console.log(process.env.ADMIN_PASSWORD ? 'كلمة المرور  : (من متغير ADMIN_PASSWORD)' : 'كلمة المرور  : ' + pw + '   (غيّرها بعد أول دخول)');
  console.log('===========================================\n');
}

/* ---------- أدوات التحقق ---------- */
const fail = (msg, status) => { throw Object.assign(new Error(msg), { status: status || 400 }); };
const str = (v, max) => String(v == null ? '' : v).trim().slice(0, max);
const digits = (v, max) => String(v == null ? '' : v).replace(/[٠-٩]/g, (d) => '٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/\D/g, '').slice(0, max);
const USERNAME_RE = /^[\p{L}\p{N}_.-]{3,40}$/u;

function cleanStudent(r) {
  const sub = r.sub === '' || r.sub == null ? 0 : Number(r.sub);
  const s = { fund: str(r.fund, 40), stage: str(r.stage, 20), name: str(r.name, 150), grade: str(r.grade, 20), nid: digits(r.nid, 20), pay: str(r.pay, 20), orphan: str(r.orphan, 5) || 'لا', phone: digits(r.phone, 15), sub };
  if (!s.fund || !s.name) fail('الاسم ورقم الصندوق مطلوبان');
  if (!STAGES.includes(s.stage)) fail('المرحلة غير صحيحة');
  if (!PAY.includes(s.pay)) fail('حالة السداد غير صحيحة');
  if (s.orphan !== 'نعم' && s.orphan !== 'لا') fail('قيمة اليتيم غير صحيحة');
  if (s.nid && s.nid.length !== 14) fail('الرقم القومي يجب أن يتكون من 14 رقماً');
  if (!Number.isFinite(s.sub) || s.sub < 0 || s.sub > 1e9) fail('قيمة الاشتراك غير صحيحة');
  return s;
}
function checkNewLogin(username, password, exceptId) {
  if (!USERNAME_RE.test(username)) fail('اسم الدخول 3 إلى 40 حرفاً (حروف وأرقام و _ . -)');
  if (password != null && (password.length < 6 || password.length > 100)) fail('كلمة المرور يجب ألا تقل عن 6 أحرف');
  const ex = get('SELECT id FROM users WHERE username=?', username);
  if (ex && ex.id !== exceptId) fail('اسم الدخول مستخدم بالفعل', 409);
}

/* ---------- الصلاحيات ---------- */
function canInst(u, instId) {
  const i = get('SELECT gov FROM insts WHERE id=?', instId);
  if (!i) return false;
  if (u.role === 'general') return true;
  if (u.role === 'gov') return i.gov === u.gov;
  return u.inst === instId;
}
const needInst = (u, id) => { if (!canInst(u, id)) fail('لا تملك صلاحية على هذا المعهد', 403); };
const needAdmin = (u) => { if (u.role === 'inst') fail('هذه العملية للمديرين فقط', 403); };
const needGeneral = (u) => { if (u.role !== 'general') fail('هذه العملية للمدير العام فقط', 403); };

/* ---------- البيانات حسب الصلاحية ---------- */
function metaFor(u) {
  let govs, insts, users;
  const uf = 'id,username,role,name,gov,inst';
  if (u.role === 'general') {
    govs = all('SELECT id,name FROM govs ORDER BY rowid'); insts = all('SELECT id,name,gov FROM insts'); users = all(`SELECT ${uf} FROM users`);
  } else if (u.role === 'gov') {
    govs = all('SELECT id,name FROM govs WHERE id=?', u.gov); insts = all('SELECT id,name,gov FROM insts WHERE gov=?', u.gov);
    users = all(`SELECT ${uf} FROM users WHERE role='inst' AND inst IN (SELECT id FROM insts WHERE gov=?)`, u.gov);
  } else {
    const i = get('SELECT gov FROM insts WHERE id=?', u.inst);
    govs = i ? all('SELECT id,name FROM govs WHERE id=?', i.gov) : []; insts = all('SELECT id,name,gov FROM insts WHERE id=?', u.inst); users = [];
  }
  return { user: publicUser(u), govs, insts, users };
}
function dataFor(u) {
  const sc = u.role === 'general' ? ['', []] : u.role === 'gov' ? ['WHERE inst IN (SELECT id FROM insts WHERE gov=?)', [u.gov]] : ['WHERE inst=?', [u.inst]];
  return {
    students: all('SELECT id,inst,fund,stage,name,grade,nid,pay,orphan,phone,sub FROM students ' + sc[0], ...sc[1]),
    aid: all('SELECT id,inst,student,type,amount,date,note FROM aid ' + sc[0], ...sc[1])
  };
}

/* ---------- العمليات ---------- */
const OPS = {
  'student.save'(u, b) {
    const rec = cleanStudent(b.rec || {});
    if (b.id) {
      const ex = get('SELECT * FROM students WHERE id=?', String(b.id));
      if (!ex) fail('الطالب غير موجود', 404);
      needInst(u, ex.inst);
      if (get('SELECT 1 AS x FROM students WHERE inst=? AND fund=? AND id<>?', ex.inst, rec.fund, ex.id)) fail('رقم الصندوق مسجل لطالب آخر في هذا المعهد', 409);
      run('UPDATE students SET fund=?,stage=?,name=?,grade=?,nid=?,pay=?,orphan=?,phone=?,sub=? WHERE id=?', rec.fund, rec.stage, rec.name, rec.grade, rec.nid, rec.pay, rec.orphan, rec.phone, rec.sub, ex.id);
      return { student: Object.assign({ id: ex.id, inst: ex.inst }, rec) };
    }
    const inst = str((b.rec || {}).inst, 40);
    needInst(u, inst);
    if (get('SELECT 1 AS x FROM students WHERE inst=? AND fund=?', inst, rec.fund)) fail('رقم الصندوق مسجل لطالب آخر في هذا المعهد', 409);
    const id = uid();
    run('INSERT INTO students(id,inst,fund,stage,name,grade,nid,pay,orphan,phone,sub) VALUES(?,?,?,?,?,?,?,?,?,?,?)', id, inst, rec.fund, rec.stage, rec.name, rec.grade, rec.nid, rec.pay, rec.orphan, rec.phone, rec.sub);
    return { student: Object.assign({ id, inst }, rec) };
  },
  'student.delete'(u, b) {
    const ex = get('SELECT inst FROM students WHERE id=?', String(b.id));
    if (!ex) return {};
    needInst(u, ex.inst);
    run('DELETE FROM students WHERE id=?', String(b.id));
    return {};
  },
  'student.import'(u, b) {
    const recs = Array.isArray(b.records) ? b.records : fail('بيانات غير صالحة');
    if (recs.length > 50000) fail('الحد الأقصى 50000 صف في المرة الواحدة', 413);
    const ok = {}; let added = 0, updated = 0, skipped = 0;
    tx(() => {
      for (const r of recs) {
        try {
          const inst = str(r.inst, 40);
          if (!(inst in ok)) ok[inst] = canInst(u, inst);
          if (!ok[inst]) { skipped++; continue; }
          const rec = cleanStudent(r);
          const ex = get('SELECT id FROM students WHERE inst=? AND fund=?', inst, rec.fund);
          if (ex) { run('UPDATE students SET stage=?,name=?,grade=?,nid=?,pay=?,orphan=?,phone=?,sub=? WHERE id=?', rec.stage, rec.name, rec.grade, rec.nid, rec.pay, rec.orphan, rec.phone, rec.sub, ex.id); updated++; }
          else { run('INSERT INTO students(id,inst,fund,stage,name,grade,nid,pay,orphan,phone,sub) VALUES(?,?,?,?,?,?,?,?,?,?,?)', uid(), inst, rec.fund, rec.stage, rec.name, rec.grade, rec.nid, rec.pay, rec.orphan, rec.phone, rec.sub); added++; }
        } catch (e) { skipped++; }
      }
    });
    return { added, updated, skipped };
  },
  'aid.add'(u, b) {
    const inst = str(b.inst, 40); needInst(u, inst);
    const a = { student: str(b.student, 150), type: str(b.type, 50), amount: b.amount === '' || b.amount == null ? 0 : Number(b.amount), date: str(b.date, 10), note: str(b.note, 500) };
    if (!a.student) fail('اسم الطالب مطلوب');
    if (!AID_TYPES.includes(a.type)) fail('نوع الحالة غير صحيح');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(a.date)) fail('التاريخ غير صحيح');
    if (!Number.isFinite(a.amount) || a.amount < 0 || a.amount > 1e9) fail('قيمة المساعدة غير صحيحة');
    const id = uid();
    run('INSERT INTO aid(id,inst,student,type,amount,date,note) VALUES(?,?,?,?,?,?,?)', id, inst, a.student, a.type, a.amount, a.date, a.note);
    return { aid: Object.assign({ id, inst }, a) };
  },
  'aid.delete'(u, b) {
    const ex = get('SELECT inst FROM aid WHERE id=?', String(b.id));
    if (!ex) return {};
    needInst(u, ex.inst);
    run('DELETE FROM aid WHERE id=?', String(b.id));
    return {};
  },
  'gov.add'(u, b) {
    needGeneral(u);
    const name = str(b.name, 80); if (!name) fail('اسم المحافظة مطلوب');
    if (get('SELECT 1 AS x FROM govs WHERE name=?', name)) fail('المحافظة موجودة بالفعل', 409);
    run('INSERT INTO govs(id,name) VALUES(?,?)', uid(), name);
    return {};
  },
  'gov.delete'(u, b) {
    needGeneral(u);
    const id = str(b.id, 40);
    if (get('SELECT 1 AS x FROM insts WHERE gov=?', id)) fail('لا يمكن حذف محافظة فيها معاهد');
    tx(() => { run("DELETE FROM users WHERE role='gov' AND gov=?", id); run('DELETE FROM govs WHERE id=?', id); });
    return {};
  },
  'inst.add'(u, b) {
    needAdmin(u);
    const gov = u.role === 'gov' ? u.gov : str(b.gov, 40);
    const name = str(b.name, 150), username = str(b.username, 40), password = String(b.password == null ? '' : b.password);
    if (!name) fail('اسم المعهد مطلوب');
    if (!get('SELECT 1 AS x FROM govs WHERE id=?', gov)) fail('المحافظة غير موجودة');
    if (get('SELECT 1 AS x FROM insts WHERE gov=? AND name=?', gov, name)) fail('يوجد معهد بنفس الاسم في هذه المحافظة', 409);
    checkNewLogin(username, password);
    const id = uid();
    tx(() => { run('INSERT INTO insts(id,name,gov) VALUES(?,?,?)', id, name, gov); run("INSERT INTO users(id,username,hash,role,name,inst) VALUES(?,?,?,'inst',?,?)", uid(), username, hashPassword(password), name, id); });
    return {};
  },
  'inst.delete'(u, b) {
    needAdmin(u);
    const id = str(b.id, 40); needInst(u, id);
    tx(() => { run("DELETE FROM users WHERE role='inst' AND inst=?", id); run('DELETE FROM insts WHERE id=?', id); });
    return {};
  },
  'inst.cred'(u, b) {
    needAdmin(u);
    const id = str(b.id, 40); needInst(u, id);
    const us = get("SELECT * FROM users WHERE role='inst' AND inst=?", id);
    if (!us) fail('حساب المعهد غير موجود', 404);
    const username = str(b.username, 40), password = b.password ? String(b.password) : null;
    checkNewLogin(username, password, us.id);
    if (password) run('UPDATE users SET username=?,hash=? WHERE id=?', username, hashPassword(password), us.id);
    else run('UPDATE users SET username=? WHERE id=?', username, us.id);
    return {};
  },
  'govadmin.set'(u, b) {
    needGeneral(u);
    const gov = str(b.gov, 40);
    if (!get('SELECT 1 AS x FROM govs WHERE id=?', gov)) fail('المحافظة غير موجودة');
    const us = get("SELECT * FROM users WHERE role='gov' AND gov=?", gov);
    const username = str(b.username, 40), name = str(b.name, 100), password = b.password ? String(b.password) : null;
    if (!us && !password) fail('كلمة المرور مطلوبة');
    checkNewLogin(username, password, us && us.id);
    if (us) {
      if (password) run('UPDATE users SET username=?,name=?,hash=? WHERE id=?', username, name, hashPassword(password), us.id);
      else run('UPDATE users SET username=?,name=? WHERE id=?', username, name, us.id);
    } else run("INSERT INTO users(id,username,hash,role,name,gov) VALUES(?,?,?,'gov',?,?)", uid(), username, hashPassword(password), name, gov);
    return {};
  },
  'gm.add'(u, b) {
    needGeneral(u);
    const username = str(b.username, 40), name = str(b.name, 100), password = String(b.password == null ? '' : b.password);
    checkNewLogin(username, password);
    run("INSERT INTO users(id,username,hash,role,name) VALUES(?,?,?,'general',?)", uid(), username, hashPassword(password), name);
    return {};
  },
  'gm.delete'(u, b) {
    needGeneral(u);
    const id = str(b.id, 40);
    if (id === u.id) fail('لا يمكنك حذف حسابك');
    if (get("SELECT COUNT(*) AS n FROM users WHERE role='general'").n < 2) fail('لا يمكن حذف آخر مدير عام');
    run("DELETE FROM users WHERE id=? AND role='general'", id);
    return {};
  },
  'account.password'(u, b) {
    const pw = String(b.password == null ? '' : b.password);
    if (!checkPassword(String(b.current == null ? '' : b.current), u.hash)) fail('كلمة المرور الحالية غير صحيحة', 403);
    if (pw.length < 6 || pw.length > 100) fail('كلمة المرور يجب ألا تقل عن 6 أحرف');
    const h = hashPassword(pw);
    run('UPDATE users SET hash=? WHERE id=?', h, u.id);
    return { token: sign(Object.assign({}, u, { hash: h })) };
  }
};

/* ---------- الخادم ---------- */
const fails = new Map();
function clientIp(req) {
  if (TRUST_PROXY && req.headers['x-forwarded-for']) return String(req.headers['x-forwarded-for']).split(',')[0].trim();
  return req.socket.remoteAddress || '';
}
function throttled(ip) {
  const f = fails.get(ip);
  if (!f) return false;
  if (Date.now() - f.t > 15 * 60e3) { fails.delete(ip); return false; }
  return f.n >= 8;
}
function noteFail(ip) { const f = fails.get(ip); if (!f || Date.now() - f.t > 15 * 60e3) fails.set(ip, { n: 1, t: Date.now() }); else f.n++; }

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > limit) { reject(Object.assign(new Error('الطلب كبير جداً'), { status: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {}); } catch (e) { reject(Object.assign(new Error('بيانات غير صالحة'), { status: 400 })); } });
    req.on('error', reject);
  });
}
const SEC = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY'
};
function send(req, res, status, obj, type) {
  const body = Buffer.from(type ? obj : JSON.stringify(obj));
  const headers = Object.assign({ 'Content-Type': type || 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }, SEC);
  if (body.length > 1024 && /\bgzip\b/.test(req.headers['accept-encoding'] || '')) {
    zlib.gzip(body, (err, z) => {
      if (err) { res.writeHead(500); return res.end(); }
      res.writeHead(status, Object.assign(headers, { 'Content-Encoding': 'gzip', 'Content-Length': z.length })); res.end(z);
    });
  } else { res.writeHead(status, Object.assign(headers, { 'Content-Length': body.length })); res.end(body); }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  try {
    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) return send(req, res, 200, fs.readFileSync(INDEX), 'text/html; charset=utf-8');
    if (req.method === 'GET' && url.pathname === '/healthz') return send(req, res, 200, { ok: true });
    if (!url.pathname.startsWith('/api/')) return send(req, res, 404, { error: 'غير موجود' });

    if (req.method === 'POST' && url.pathname === '/api/login') {
      const ip = clientIp(req);
      if (throttled(ip)) return send(req, res, 429, { error: 'محاولات كثيرة، انتظر 15 دقيقة ثم حاول مرة أخرى' });
      const b = await readBody(req, 10e3);
      const u = get('SELECT * FROM users WHERE username=?', str(b.username, 40));
      const ok = checkPassword(String(b.password == null ? '' : b.password).slice(0, 200), u ? u.hash : DUMMY_HASH);
      if (!u || !ok) { noteFail(ip); return send(req, res, 401, { error: 'اسم المستخدم أو كلمة المرور غير صحيحة' }); }
      fails.delete(ip);
      return send(req, res, 200, { token: sign(u) });
    }

    const auth = String(req.headers.authorization || '');
    const user = auth.startsWith('Bearer ') ? userFromToken(auth.slice(7)) : null;
    if (!user) return send(req, res, 401, { error: 'انتهت الجلسة، سجّل الدخول من جديد' });

    if (req.method === 'GET' && url.pathname === '/api/meta') return send(req, res, 200, metaFor(user));
    if (req.method === 'GET' && url.pathname === '/api/data') return send(req, res, 200, dataFor(user));
    if (req.method === 'POST' && url.pathname === '/api/op') {
      const b = await readBody(req, 25e6);
      const fn = Object.prototype.hasOwnProperty.call(OPS, b.op) ? OPS[b.op] : null;
      if (!fn) return send(req, res, 400, { error: 'عملية غير معروفة' });
      return send(req, res, 200, fn(user, b) || {});
    }
    return send(req, res, 404, { error: 'غير موجود' });
  } catch (e) {
    const status = e.status || 500;
    if (status === 500) console.error(e);
    send(req, res, status, { error: status === 500 ? 'خطأ في الخادم' : e.message });
  }
});
server.listen(PORT, () => console.log('الخادم يعمل على المنفذ ' + PORT));
