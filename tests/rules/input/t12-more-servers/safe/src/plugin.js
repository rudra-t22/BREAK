const fs = require("node:fs");
const { pipeline } = require("node:stream/promises");
const KINDS = [
  { ending: ".pdf", start: Buffer.from("%PDF-") },
  { ending: ".png", start: Buffer.from([0x89, 0x50, 0x4e, 0x47]) },
];

module.exports = async function (fastify) {
  fastify.register(require("@fastify/multipart"), { limits: { fileSize: 5_000_000 } });

  fastify.post("/plans", async (request, reply) => {
    const part = await request.file();
    const content = await part.toBuffer();
    const kind = KINDS.find((k) => content.subarray(0, k.start.length).equals(k.start));
    if (!kind) return reply.code(415).send();
    await fs.promises.writeFile(`plans/${Date.now()}${kind.ending}`, content);
    return { ok: true };
  });

  fastify.post("/log", async (request) => {
    const part = await request.file();
    await pipeline(part.file, fs.createWriteStream(`private/${Date.now()}.bin`));
    return { ok: true };
  });
};
