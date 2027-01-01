const express = require("express");
const Recipe = require("../models/recipe");
const Cook = require("../models/cook");
const { need_login, need_moderator } = require("../lib/guards");

const router = express.Router();
router.use(need_login, need_moderator);

router.get("/", async (req, res) => {
  const recipes = await Recipe.find().sort({ createdAt: -1 }).limit(100);
  res.render("moderation", { recipes });
});

router.post("/hide/:id", async (req, res) => {
  await Recipe.findByIdAndUpdate(req.params.id, { hidden: true });
  res.redirect("/moderation");
});

router.post("/remove-cook/:id", async (req, res) => {
  await Recipe.deleteMany({ owner: req.params.id });
  await Cook.findByIdAndDelete(req.params.id);
  res.redirect("/moderation");
});

module.exports = router;
