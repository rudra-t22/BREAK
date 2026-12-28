const mongoose = require("mongoose");

const userSchema = new mongoose.Schema({
  email: { type: String, unique: true, required: true },
  passwordHash: { type: String, required: true },
  avatar: String,
  creditCents: { type: Number, default: 0 },
});

const orderSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
  quantity: Number,
  totalCents: Number,
  status: String,
});

const promoSchema = new mongoose.Schema({
  code: { type: String, unique: true },
  valueCents: Number,
});

const redemptionSchema = new mongoose.Schema({
  promo: { type: mongoose.Schema.Types.ObjectId, ref: "Promo" },
  user: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
});
redemptionSchema.index({ promo: 1, user: 1 }, { unique: true });

module.exports = {
  User: mongoose.model("User", userSchema),
  Order: mongoose.model("Order", orderSchema),
  Promo: mongoose.model("Promo", promoSchema),
  Redemption: mongoose.model("Redemption", redemptionSchema),
};
