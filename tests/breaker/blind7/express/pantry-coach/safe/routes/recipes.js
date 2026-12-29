const router = require('express').Router();
const Recipe = require('../models/Recipe');
const { protect, editorOnly } = require('../middleware/auth');

router.get('/', async (req, res) => {
  const recipes = await Recipe.find().sort({ featured: -1, createdAt: -1 }).limit(40).populate('author', 'name');
  res.json(recipes);
});

router.post('/', protect, async (req, res) => {
  const { title, ingredients, steps } = req.body;
  const recipe = await Recipe.create({ title, ingredients, steps, author: req.user._id });
  res.status(201).json(recipe);
});

router.delete('/:id', protect, async (req, res) => {
  const recipe = await Recipe.findById(req.params.id);
  if (!recipe) return res.status(404).json({ message: 'Recipe not found' });
  if (!recipe.author.equals(req.user._id)) {
    return res.status(403).json({ message: 'You can only delete your own recipes' });
  }
  await recipe.deleteOne();
  res.json({ message: 'Recipe deleted' });
});

router.put('/:id/feature', protect, editorOnly, async (req, res) => {
  const recipe = await Recipe.findByIdAndUpdate(req.params.id, { featured: true }, { new: true });
  if (!recipe) return res.status(404).json({ message: 'Recipe not found' });
  res.json(recipe);
});

module.exports = router;
