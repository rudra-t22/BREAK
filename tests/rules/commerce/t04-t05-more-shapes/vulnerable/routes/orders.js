const express = require("express");
const Order = require("../lib/models/order");
const router = express.Router();

router.post("/", async (req, res) => {
  const { items, totalPrice } = req.body;
  const order = new Order({ user: req.user.id, items, totalPrice });
  await order.save();
  res.json(order);
});

module.exports = router;
