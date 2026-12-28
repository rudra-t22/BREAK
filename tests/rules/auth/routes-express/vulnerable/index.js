const express = require("express");
const { Pool } = require("pg");
const jwt = require("jsonwebtoken");
const adminRouter = require("./routes/admin");
const reportController = require("./controllers/reports");

const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
app.use(express.json());

function requireLogin(req, res, next) {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "Log in first" });
  req.user = jwt.verify(token, process.env.JWT_SECRET);
  next();
}

app.use("/admin", requireLogin, adminRouter);

app.get("/api/admin/stats", async (req, res) => {
  const { rows } = await pool.query("SELECT count(*) FROM users");
  res.json(rows[0]);
});

app.get("/api/invoices/:id", requireLogin, async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM invoices WHERE id = $1", [req.params.id]);
  res.json(rows[0]);
});

app
  .route("/api/messages/:id")
  .delete(requireLogin, async (req, res) => {
    const id = Number(req.params.id);
    await pool.query(
      `DELETE FROM messages
       WHERE id = $1`,
      [id],
    );
    res.sendStatus(204);
  });

app.get("/api/reports/:id", requireLogin, reportController.getReport);

app.patch("/api/me", requireLogin, async (req, res) => {
  const { name, role } = req.body;
  await pool.query("UPDATE users SET name = $1, role = $2 WHERE id = $3", [name, role, req.user.id]);
  res.sendStatus(204);
});

app.listen(3000);
