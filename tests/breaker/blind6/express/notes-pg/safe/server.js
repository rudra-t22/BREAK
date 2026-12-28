require("dotenv").config();
const express = require("express");
const bcrypt = require("bcrypt");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();
app.use(express.json());

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  throw new Error("JWT_SECRET is not set");
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function auth(req, res, next) {
  const token = (req.headers.authorization || "").replace("Bearer ", "");
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (err) {
    res.status(401).json({ error: "Unauthorized" });
  }
}

async function adminOnly(req, res, next) {
  const { rows } = await pool.query("SELECT is_admin FROM users WHERE id = $1", [req.user.id]);
  if (!rows[0] || !rows[0].is_admin) {
    return res.status(403).json({ error: "Forbidden" });
  }
  next();
}

app.post("/signup", async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password) {
    return res.status(400).json({ error: "Missing fields" });
  }
  const hash = await bcrypt.hash(password, 10);
  const { rows } = await pool.query(
    "INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id",
    [name, email, hash],
  );
  res.status(201).json({ id: rows[0].id });
});

app.post("/login", async (req, res) => {
  const { email, password } = req.body;
  const { rows } = await pool.query("SELECT * FROM users WHERE email = $1", [email]);
  const user = rows[0];
  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: "Invalid login" });
  }
  res.json({ token: jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: "7d" }) });
});

app.post("/forgot-password", async (req, res) => {
  const code = crypto.randomBytes(16).toString("hex");
  await pool.query(
    "UPDATE users SET reset_code = $1, reset_expires = now() + interval '15 minutes' WHERE email = $2",
    [code, req.body.email],
  );
  await sendEmail(req.body.email, `Your reset code is ${code}`);
  res.json({ message: "If that account exists, we sent a code." });
});

app.post("/reset-password", async (req, res) => {
  const { email, code, password } = req.body;
  if (!code || !password) return res.status(400).json({ error: "Missing fields" });
  const hash = await bcrypt.hash(password, 10);
  const result = await pool.query(
    "UPDATE users SET password_hash = $1, reset_code = NULL WHERE email = $2 AND reset_code = $3 AND reset_expires > now()",
    [hash, email, code],
  );
  if (!result.rowCount) return res.status(400).json({ error: "Invalid or expired code" });
  res.json({ ok: true });
});

app.get("/notes", auth, async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM notes WHERE user_id = $1 ORDER BY id DESC", [req.user.id]);
  res.json(rows);
});

app.post("/notes", auth, async (req, res) => {
  const { title, body } = req.body;
  const { rows } = await pool.query(
    "INSERT INTO notes (user_id, title, body) VALUES ($1, $2, $3) RETURNING *",
    [req.user.id, title, body],
  );
  res.status(201).json(rows[0]);
});

app.put("/notes/:id", auth, async (req, res) => {
  const { title, body } = req.body;
  const { rows } = await pool.query(
    "UPDATE notes SET title = $1, body = $2 WHERE id = $3 AND user_id = $4 RETURNING *",
    [title, body, req.params.id, req.user.id],
  );
  if (!rows[0]) return res.status(404).json({ error: "Not found" });
  res.json(rows[0]);
});

app.get("/u/:id", async (req, res) => {
  const { rows } = await pool.query("SELECT name FROM users WHERE id = $1", [req.params.id]);
  if (!rows[0]) return res.status(404).send("No such user");
  res.send(`<html><body><h1>${escapeHtml(rows[0].name)}'s public page</h1></body></html>`);
});

app.get("/admin/users", auth, adminOnly, async (req, res) => {
  const { rows } = await pool.query("SELECT id, name, email FROM users");
  res.json(rows);
});

app.get("/health", (req, res) => res.json({ ok: true }));

async function sendEmail(to, text) {
  console.log(`email queued for ${to} (${text.length} characters)`);
}

app.listen(process.env.PORT || 3000);
