const path = require("path");
const crypto = require("crypto");
const multer = require("multer");

const allowed_types = { "image/jpeg": ".jpg", "image/png": ".png", "image/webp": ".webp" };

const storage = multer.diskStorage({
  destination: path.join(__dirname, "..", "public", "uploads"),
  filename: (req, file, done) => {
    done(null, crypto.randomUUID() + path.extname(file.originalname));
  },
});

module.exports = multer({ storage });
