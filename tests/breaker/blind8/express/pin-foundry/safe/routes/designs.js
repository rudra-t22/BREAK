const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const pool = require("../lib/pool");

const UPLOADS = path.join(__dirname, "..", "uploads");
fs.mkdirSync(UPLOADS, { recursive: true });

function sniff(buffer) {
  if (buffer.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return ".png";
  if (buffer.subarray(0, 3).equals(Buffer.from([0xff, 0xd8, 0xff]))) return ".jpg";
  return null;
}

module.exports = async (fastify) => {
  fastify.addHook("preHandler", fastify.needMaker);

  fastify.get("/", async (req) => {
    const { rows } = await pool.query("select id, title, file_name from designs where maker_id = $1", [req.maker.id]);
    return rows;
  });

  fastify.post("/", async (req, reply) => {
    const part = await req.file();
    if (!part) return reply.code(400).send({ error: "Add your artwork" });
    const bytes = await part.toBuffer();
    const ext = sniff(bytes);
    if (!ext) return reply.code(415).send({ error: "PNG or JPEG only" });
    const fileName = crypto.randomUUID() + ext;
    await fs.promises.writeFile(path.join(UPLOADS, fileName), bytes);
    const title = path.basename(part.filename).slice(0, 120);
    const { rows } = await pool.query(
      "insert into designs (maker_id, title, file_name) values ($1, $2, $3) returning id, title, file_name",
      [req.maker.id, title, fileName]
    );
    return reply.code(201).send(rows[0]);
  });

  fastify.delete("/:id", async (req, reply) => {
    const { rowCount } = await pool.query("delete from designs where id = $1 and maker_id = $2", [
      req.params.id,
      req.maker.id,
    ]);
    return reply.code(rowCount ? 204 : 404).send();
  });
};
