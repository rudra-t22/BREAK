const router = require("express").Router();
const bcrypt = require("bcrypt");
const crypto = require("crypto");
const { runQuery } = require("../db/pool");
const { sendMail } = require("../helpers/mailer");

router.post("/register", async (req, res) => {
  const { email, password, fullName } = req.body;
  if (!email || !fullName || String(password).length < 8) {
    return res.status(400).json({ error: "missing details" });
  }
  const hash = await bcrypt.hash(String(password), 12);
  const [client] = await runQuery(
    "INSERT INTO clients (email, password_hash, full_name) VALUES ($1, $2, $3) ON CONFLICT (email) DO NOTHING RETURNING client_id",
    [String(email).toLowerCase(), hash, String(fullName)]
  );
  if (!client) return res.status(409).json({ error: "email in use" });
  req.session.clientId = client.client_id;
  res.status(201).json({ ok: true });
});

router.post("/login", async (req, res) => {
  const [client] = await runQuery("SELECT * FROM clients WHERE email = $1", [String(req.body.email).toLowerCase()]);
  if (!client || !(await bcrypt.compare(String(req.body.password), client.password_hash))) {
    return res.status(401).json({ error: "bad credentials" });
  }
  req.session.clientId = client.client_id;
  res.json({ ok: true });
});

router.post("/forgot", async (req, res) => {
  const email = String(req.body.email).toLowerCase();
  const code = String(crypto.randomInt(100000, 1000000));
  const rows = await runQuery(
    "UPDATE clients SET reset_code = $1, reset_expires = now() + interval '15 minutes', reset_tries = 0 WHERE email = $2 AND (reset_expires IS NULL OR reset_expires < now()) RETURNING client_id",
    [code, email]
  );
  if (rows.length) await sendMail(email, "Your reset code", `Your code is ${code}`);
  res.json({ message: "If that address exists, a code is on its way." });
});

router.post("/reset", async (req, res) => {
  const email = String(req.body.email).toLowerCase();
  const code = String(req.body.code);
  const newPassword = String(req.body.newPassword);
  if (newPassword.length < 8) return res.status(400).json({ error: "password too short" });
  const [client] = await runQuery(
    "UPDATE clients SET reset_tries = reset_tries + 1 WHERE email = $1 AND reset_expires > now() AND reset_tries < 5 RETURNING client_id, reset_code",
    [email]
  );
  if (!client || client.reset_code !== code) return res.status(400).json({ error: "wrong or expired code" });
  await runQuery(
    "UPDATE clients SET password_hash = $1, reset_code = NULL, reset_expires = NULL WHERE client_id = $2",
    [await bcrypt.hash(newPassword, 12), client.client_id]
  );
  res.json({ ok: true });
});

module.exports = router;
