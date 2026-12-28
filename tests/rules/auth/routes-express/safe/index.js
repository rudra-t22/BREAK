const express = require("express");
const { Pool } = require("pg");
const adminRouter = require("./routes/admin");
const reportController = require("./controllers/reports");
const { requireLogin, isAdmin } = require("./middleware/auth");

const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
app.use(express.json());

app.use("/admin", requireLogin, isAdmin, adminRouter);
app.use("/api/admin", isAdmin);

app.get("/api/admin/stats", async (req, res) => {
  const { rows } = await pool.query("SELECT count(*) FROM users");
  res.json(rows[0]);
});

app.get("/api/products/:id", async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM products WHERE id = $1", [req.params.id]);
  res.json(rows[0]);
});

app.get("/api/invoices/:id", requireLogin, async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM invoices WHERE id = $1 AND user_id = $2", [
    req.params.id,
    req.user.id,
  ]);
  res.json(rows[0]);
});

app
  .route("/api/messages/:id")
  .delete(requireLogin, async (req, res) => {
    const { rows } = await pool.query("SELECT * FROM messages WHERE id = $1", [req.params.id]);
    if (rows[0].sender_id !== req.user.id) return res.sendStatus(404);
    await pool.query("DELETE FROM messages WHERE id = $1", [req.params.id]);
    res.sendStatus(204);
  });

app.get("/api/reports/:id", requireLogin, reportController.getReport);

app.patch("/api/me", requireLogin, async (req, res) => {
  const { name } = req.body;
  await pool.query("UPDATE users SET name = $1 WHERE id = $2", [name, req.user.id]);
  res.sendStatus(204);
});

app.listen(3000);
