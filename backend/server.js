import express from "express";
import helmet from "helmet";
import jwt from "jsonwebtoken";
import bcrypt from "bcryptjs";
import pg from "pg";
import crypto from "node:crypto";

const { Pool } = pg;
const app = express();
app.disable("x-powered-by");
app.use(helmet());
app.use(express.json({ limit: "128kb" }));

const required = ["DATABASE_URL", "JWT_SECRET", "APP_ORIGIN", "RESEND_API_KEY", "MAIL_FROM"];
for (const key of required) if (!process.env[key]) console.warn("Missing environment variable:", key);
if (!process.env.JWT_SECRET) {
  console.error("JWT_SECRET is required.");
  process.exit(1);
}
const pool = process.env.DATABASE_URL ? new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : undefined
}) : null;
const origin = process.env.APP_ORIGIN;
app.use((req, res, next) => {
  if (req.headers.origin === origin) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS");
  }
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

if (pool) await pool.query(`
CREATE TABLE IF NOT EXISTS users (
  id BIGSERIAL PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  email_verified BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS email_tokens (
  token_hash TEXT PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL CHECK (purpose IN ('verify','reset')),
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS hangar_ships (
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  ship_key TEXT NOT NULL,
  quantity INTEGER NOT NULL DEFAULT 1 CHECK (quantity BETWEEN 1 AND 999),
  sources TEXT[] NOT NULL DEFAULT ARRAY['manual'],
  notes TEXT NOT NULL DEFAULT '',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, ship_key)
);
CREATE INDEX IF NOT EXISTS email_tokens_user_idx ON email_tokens(user_id);
`);

function asyncRoute(fn) { return (req,res,next) => {
  if (!pool) return res.status(503).json({ error:"数据库尚未连接，请稍后再试。" });
  Promise.resolve(fn(req,res,next)).catch(next);
}; }
function tokenHash(token) { return crypto.createHash("sha256").update(token).digest("hex"); }
function issueAuth(user) {
  return jwt.sign({ sub: String(user.id), email: user.email }, process.env.JWT_SECRET, { expiresIn: "7d", issuer: "verseatlas" });
}
function auth(req,res,next) {
  const value = req.headers.authorization || "";
  try {
    const raw = value.startsWith("Bearer ") ? value.slice(7) : "";
    req.user = jwt.verify(raw, process.env.JWT_SECRET, { issuer: "verseatlas" });
    next();
  } catch { res.status(401).json({ error: "请先登录。" }); }
}
async function sendMail(to, subject, html) {
  if (!process.env.RESEND_API_KEY || !process.env.MAIL_FROM) throw new Error("邮件服务尚未配置");
  const response = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${process.env.RESEND_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({ from: process.env.MAIL_FROM, to: [to], subject, html })
  });
  if (!response.ok) throw new Error("邮件发送失败");
}
async function createMailToken(user, purpose) {
  const token = crypto.randomBytes(32).toString("hex");
  await pool.query("DELETE FROM email_tokens WHERE user_id=$1 AND purpose=$2", [user.id,purpose]);
  await pool.query("INSERT INTO email_tokens(token_hash,user_id,purpose,expires_at) VALUES($1,$2,$3,now()+interval '30 minutes')", [tokenHash(token),user.id,purpose]);
  return token;
}
app.get("/healthz", (req,res) => res.json({ ok:true, service:"verseatlas-hangar-api" }));

app.post("/api/auth/register", asyncRoute(async (req,res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  if (!/^\S+@\S+\.\S+$/.test(email) || email.length > 254 || password.length < 10 || password.length > 72)
    return res.status(400).json({ error:"请填写有效邮箱；密码长度需为 10–72 个字符。" });
  const hash = await bcrypt.hash(password, 12);
  let user;
  try {
    const result = await pool.query("INSERT INTO users(email,password_hash) VALUES($1,$2) RETURNING id,email", [email,hash]);
    user = result.rows[0];
  } catch (e) {
    if (e.code === "23505") return res.status(409).json({ error:"该邮箱已注册，请登录或重置密码。" });
    throw e;
  }
  const token = await createMailToken(user,"verify");
  const link = `${origin}/?verify=${encodeURIComponent(token)}`;
  await sendMail(email,"验证你的 VerseAtlas 邮箱",`<p>请点击链接验证邮箱：</p><p><a href="${link}">验证邮箱</a></p><p>链接 30 分钟内有效。</p>`);
  res.status(201).json({ message:"注册成功，请查收验证邮件。" });
}));

app.post("/api/auth/verify", asyncRoute(async (req,res) => {
  const token = String(req.body.token || "");
  const result = await pool.query("SELECT user_id FROM email_tokens WHERE token_hash=$1 AND purpose='verify' AND expires_at>now()",[tokenHash(token)]);
  if (!result.rowCount) return res.status(400).json({ error:"验证链接无效或已过期。" });
  await pool.query("UPDATE users SET email_verified=true WHERE id=$1",[result.rows[0].user_id]);
  await pool.query("DELETE FROM email_tokens WHERE token_hash=$1",[tokenHash(token)]);
  res.json({ message:"邮箱验证成功，现在可以登录。" });
}));

app.post("/api/auth/login", asyncRoute(async (req,res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const result = await pool.query("SELECT id,email,password_hash,email_verified FROM users WHERE email=$1",[email]);
  const user = result.rows[0];
  if (!user || !(await bcrypt.compare(password,user.password_hash))) return res.status(401).json({ error:"邮箱或密码不正确。" });
  if (!user.email_verified) return res.status(403).json({ error:"请先完成邮箱验证。" });
  res.json({ token:issueAuth(user), user:{ email:user.email } });
}));

app.get("/api/me", auth, asyncRoute(async (req,res) => res.json({ email:req.user.email })));

app.get("/api/hangar", auth, asyncRoute(async (req,res) => {
  const result = await pool.query("SELECT ship_key AS name, quantity, sources, notes, updated_at FROM hangar_ships WHERE user_id=$1 ORDER BY ship_key",[req.user.sub]);
  res.json({ ships:result.rows });
}));
app.put("/api/hangar", auth, asyncRoute(async (req,res) => {
  if (!Array.isArray(req.body.ships) || req.body.ships.length > 500) return res.status(400).json({ error:"机库数据格式不正确。" });
  const clean = [];
  for (const item of req.body.ships) {
    const name = String(item.name || "").trim();
    const quantity = Number(item.quantity ?? 1);
    const sources = Array.isArray(item.sources) ? [...new Set(item.sources.map(String).filter(s=>["rsi","in_game","manual"].includes(s)))] : ["manual"];
    const notes = String(item.notes || "").slice(0,500);
    if (!name || name.length > 120 || !Number.isInteger(quantity) || quantity < 1 || quantity > 999) return res.status(400).json({ error:"舰船名称或数量无效。" });
    clean.push({name,quantity,sources:sources.length?sources:["manual"],notes});
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("DELETE FROM hangar_ships WHERE user_id=$1",[req.user.sub]);
    for (const s of clean) await client.query(
      "INSERT INTO hangar_ships(user_id,ship_key,quantity,sources,notes) VALUES($1,$2,$3,$4,$5)",
      [req.user.sub,s.name,s.quantity,s.sources,s.notes]
    );
    await client.query("COMMIT");
  } catch (e) { await client.query("ROLLBACK"); throw e; }
  finally { client.release(); }
  res.json({ saved:clean.length });
}));

app.use((err,req,res,next) => {
  console.error(err.message);
  res.status(500).json({ error:"服务器暂时无法处理请求。" });
});
const port = Number(process.env.PORT || 10000);
app.listen(port, () => console.log(`VerseAtlas hangar API listening on ${port}`));
