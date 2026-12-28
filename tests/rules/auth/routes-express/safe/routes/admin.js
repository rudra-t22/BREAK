const express = require("express");
const { PrismaClient } = require("@prisma/client");

const router = express.Router();
const prisma = new PrismaClient();

router.get("/orders", async (req, res) => {
  res.json(await prisma.order.findMany());
});

module.exports = router;
