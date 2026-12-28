const { PrismaClient } = require("@prisma/client");
const prisma = new PrismaClient();

exports.getReport = async (req, res) => {
  const report = await prisma.report.findUnique({ where: { id: req.params.id } });
  if (report?.userId !== req.user.id) return res.sendStatus(404);
  res.json(report);
};
