const express = require("express");
const bcrypt = require("bcrypt");
const Cook = require("../models/cook");
const { need_login } = require("../lib/guards");

const router = express.Router();

router.get("/login", (req, res) => res.render("login", { problem: null }));

router.post("/register", async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password || password.length < 8) {
    return res.render("login", { problem: "Pick a name and a password of 8+ characters." });
  }
  const password_hash = await bcrypt.hash(password, 12);
  const cook = await Cook.create({ username: String(username), password_hash });
  req.session.cook_id = cook.id;
  res.redirect("/recipes");
});

router.post("/login", async (req, res) => {
  const cook = await Cook.findOne({ username: String(req.body.username) });
  const matches = cook && (await bcrypt.compare(String(req.body.password), cook.password_hash));
  if (!matches) return res.render("login", { problem: "Those details do not match." });
  req.session.regenerate(() => {
    req.session.cook_id = cook.id;
    res.redirect("/recipes");
  });
});

router.post("/logout", (req, res) => req.session.destroy(() => res.redirect("/login")));

router.post("/profile", need_login, async (req, res) => {
  const changes = {
    bio: String(req.body.bio || "").slice(0, 300),
    favourite_cuisine: String(req.body.favourite_cuisine || "").slice(0, 40),
  };
  await Cook.findByIdAndUpdate(req.session.cook_id, changes, { runValidators: true });
  res.redirect("/recipes");
});

module.exports = router;
