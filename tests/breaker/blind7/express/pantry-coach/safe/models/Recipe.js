const mongoose = require('mongoose');

const recipeSchema = new mongoose.Schema(
  {
    author: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    title: { type: String, required: true, maxlength: 120 },
    ingredients: [String],
    steps: { type: String, required: true, maxlength: 8000 },
    featured: { type: Boolean, default: false },
  },
  { timestamps: true }
);

module.exports = mongoose.model('Recipe', recipeSchema);
