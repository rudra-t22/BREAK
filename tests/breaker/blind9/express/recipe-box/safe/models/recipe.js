const { Schema, model } = require("mongoose");

const recipe_schema = new Schema(
  {
    owner: { type: Schema.Types.ObjectId, ref: "Cook", required: true },
    title: { type: String, required: true, maxlength: 120 },
    ingredients: { type: String, required: true, maxlength: 3000 },
    steps: { type: String, required: true, maxlength: 6000 },
    photo: String,
    hidden: { type: Boolean, default: false },
  },
  { timestamps: true }
);

module.exports = model("Recipe", recipe_schema);
