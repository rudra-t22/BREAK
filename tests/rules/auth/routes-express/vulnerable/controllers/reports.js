const { PrismaClient } = require("@prisma/client");
const prisma = new PrismaClient();

exports.getReport = async (req, res) => {
  const report = await prisma.report.findUnique({ where: { id: req.params.id } });
  res.json(report);
};
