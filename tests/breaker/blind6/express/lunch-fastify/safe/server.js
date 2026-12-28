import Fastify from "fastify";
import fastifyJwt from "@fastify/jwt";
import multipart from "@fastify/multipart";
import { createWriteStream } from "node:fs";
import { pipeline } from "node:stream/promises";
import { randomUUID } from "node:crypto";
import path from "node:path";
import bcrypt from "bcryptjs";
import pg from "pg";

const db = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const app = Fastify({ logger: true });

await app.register(fastifyJwt, { secret: process.env.JWT_SECRET });
await app.register(multipart, { limits: { fileSize: 2 * 1024 * 1024, files: 1 } });

async function authenticate(request, reply) {
  try {
    await request.jwtVerify();
  } catch {
    reply.code(401).send({ error: "Unauthorized" });
  }
}

async function onlyStaff(request, reply) {
  const { rows } = await db.query("SELECT role FROM users WHERE id = $1", [request.user.id]);
  if (rows[0]?.role !== "staff") return reply.code(403).send({ error: "Staff only" });
}

app.post("/login", async (request, reply) => {
  const { email, password } = request.body;
  const { rows } = await db.query("SELECT * FROM users WHERE email = $1", [email]);
  if (!rows[0] || !(await bcrypt.compare(password, rows[0].password_hash))) {
    return reply.code(401).send({ error: "Invalid login" });
  }
  return { token: app.jwt.sign({ id: rows[0].id }) };
});

app.get("/menu", async () => (await db.query("SELECT * FROM dishes")).rows);

const orderSchema = {
  body: {
    type: "object",
    required: ["dishId", "quantity"],
    properties: {
      dishId: { type: "integer" },
      quantity: { type: "integer", minimum: 1, maximum: 10 },
    },
  },
};

app.post("/orders", { schema: orderSchema, preHandler: authenticate }, async (request, reply) => {
  const { dishId, quantity } = request.body;
  const { rows } = await db.query("SELECT price_cents FROM dishes WHERE id = $1", [dishId]);
  if (!rows[0]) return reply.code(404).send({ error: "No such dish" });
  const total = rows[0].price_cents * quantity;
  await db.query("UPDATE users SET tab_cents = tab_cents + $1 WHERE id = $2", [total, request.user.id]);
  await db.query("INSERT INTO orders (user_id, dish_id, quantity) VALUES ($1, $2, $3)", [
    request.user.id,
    dishId,
    quantity,
  ]);
  return { total };
});

app.get("/orders/:id", { preHandler: authenticate }, async (request, reply) => {
  const { rows } = await db.query("SELECT * FROM orders WHERE id = $1 AND user_id = $2", [
    request.params.id,
    request.user.id,
  ]);
  if (!rows[0]) return reply.code(404).send({ error: "Not found" });
  return rows[0];
});

app.post("/vouchers/redeem", { preHandler: authenticate }, async (request, reply) => {
  const { rows } = await db.query(
    "UPDATE vouchers SET redeemed = true WHERE code = $1 AND redeemed = false RETURNING value_cents",
    [request.body.code],
  );
  const voucher = rows[0];
  if (!voucher) return reply.code(400).send({ error: "Invalid voucher" });
  await db.query("UPDATE users SET tab_cents = tab_cents - $1 WHERE id = $2", [
    voucher.value_cents,
    request.user.id,
  ]);
  return { added: voucher.value_cents };
});

app.post("/admin/dishes/:id/photo", { preHandler: [authenticate, onlyStaff] }, async (request, reply) => {
  const file = await request.file();
  if (!file) return reply.code(400).send({ error: "No file" });
  const extensions = { "image/png": ".png", "image/jpeg": ".jpg" };
  if (!Object.hasOwn(extensions, file.mimetype)) return reply.code(415).send({ error: "PNG or JPEG only" });
  const target = path.join("public", "photos", randomUUID() + extensions[file.mimetype]);
  await pipeline(file.file, createWriteStream(target));
  if (file.file.truncated) return reply.code(413).send({ error: "File too large" });
  await db.query("UPDATE dishes SET photo = $1 WHERE id = $2", [path.basename(target), request.params.id]);
  return { ok: true };
});

app.get("/admin/orders", { preHandler: [authenticate, onlyStaff] }, async () => {
  const { rows } = await db.query(
    "SELECT o.*, u.email FROM orders o JOIN users u ON u.id = o.user_id ORDER BY o.id DESC",
  );
  return rows;
});

await app.listen({ port: 3000, host: "0.0.0.0" });
