const express = require("express");
const Recipe = require("../models/recipe");
const upload = require("../lib/photo_upload");
const { need_login } = require("../lib/guards");

const router = express.Router();

router.get("/", async (req, res) => {
  const recipes = await Recipe.find({ hidden: false }).sort({ createdAt: -1 }).limit(50);
  res.render("recipes", { recipes, cook_id: req.session.cook_id });
});

router.post("/", need_login, upload.single("photo"), async (req, res) => {
  const { title, ingredients, steps } = req.body;
  await Recipe.create({
    owner: req.session.cook_id,
    title,
    ingredients,
    steps,
    photo: req.file ? req.file.filename : undefined,
  });
  res.redirect("/recipes");
});

router.get("/:id", async (req, res) => {
  const recipe = await Recipe.findOne({ _id: req.params.id, hidden: false }).populate("owner", "username");
  if (!recipe) return res.sendStatus(404);
  res.render("recipe", { recipe, cook_id: req.session.cook_id });
});

router.post("/:id/edit", need_login, async (req, res) => {
  const { title, ingredients, steps } = req.body;
  await Recipe.findOneAndUpdate(
    { _id: req.params.id, owner: req.session.cook_id },
    { title, ingredients, steps },
    { runValidators: true }
  );
  res.redirect("/recipes/" + encodeURIComponent(req.params.id));
});

router.post("/:id/delete", need_login, async (req, res) => {
  const result = await Recipe.deleteOne({ _id: req.params.id, owner: req.session.cook_id });
  if (!result.deletedCount) return res.sendStatus(404);
  res.redirect("/recipes");
});

module.exports = router;
