const mongoose = require('mongoose');

const userSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    email: { type: String, required: true, unique: true, lowercase: true },
    password: { type: String, required: true },
    diet: { type: String, default: '' },
    role: { type: String, enum: ['cook', 'editor'], default: 'cook' },
  },
  { timestamps: true }
);

module.exports = mongoose.model('User', userSchema);
