const { Schema, model } = require("mongoose");

const cook_schema = new Schema({
  username: { type: String, unique: true, required: true },
  password_hash: { type: String, required: true },
  bio: { type: String, default: "" },
  favourite_cuisine: { type: String, default: "" },
  account_type: { type: String, enum: ["home_cook", "moderator"], default: "home_cook" },
});

module.exports = model("Cook", cook_schema);
