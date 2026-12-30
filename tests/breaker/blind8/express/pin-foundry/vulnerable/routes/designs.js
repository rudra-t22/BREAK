const fs = require("node:fs");
const path = require("node:path");
const { pipeline } = require("node:stream/promises");
const pool = require("../lib/pool");

const UPLOADS = path.join(__dirname, "..", "uploads");
fs.mkdirSync(UPLOADS, { recursive: true });

module.exports = async (fastify) => {
  fastify.addHook("preHandler", fastify.needMaker);

  fastify.get("/", async (req) => {
    const { rows } = await pool.query("select id, title, file_name from designs where maker_id = $1", [req.maker.id]);
    return rows;
  });

  fastify.post("/", async (req, reply) => {
    const part = await req.file();
    if (!part) return reply.code(400).send({ error: "Add your artwork" });
    const fileName = `${req.maker.id}-${Date.now()}${path.extname(part.filename)}`;
    await pipeline(part.file, fs.createWriteStream(path.join(UPLOADS, fileName)));
    const title = path.basename(part.filename);
    const { rows } = await pool.query(
      "insert into designs (maker_id, title, file_name) values ($1, $2, $3) returning id, title, file_name",
      [req.maker.id, title, fileName]
    );
    return reply.code(201).send(rows[0]);
  });

  fastify.delete("/:id", async (req, reply) => {
    const { rowCount } = await pool.query("delete from designs where id = $1", [req.params.id]);
    return reply.code(rowCount ? 204 : 404).send();
  });
};
