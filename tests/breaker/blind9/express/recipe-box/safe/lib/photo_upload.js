const path = require("path");
const crypto = require("crypto");
const multer = require("multer");

const allowed_types = { "image/jpeg": ".jpg", "image/png": ".png", "image/webp": ".webp" };

const storage = multer.diskStorage({
  destination: path.join(__dirname, "..", "public", "uploads"),
  filename: (req, file, done) => {
    done(null, crypto.randomUUID() + allowed_types[file.mimetype]);
  },
});

module.exports = multer({
  storage,
  limits: { fileSize: 3 * 1024 * 1024, files: 1 },
  fileFilter: (req, file, done) => done(null, Object.hasOwn(allowed_types, file.mimetype)),
});
