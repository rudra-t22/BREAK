const storage = multer.diskStorage({ destination: "uploads/" });
const upload = multer({
  storage: storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (!["image/png", "image/jpeg"].includes(file.mimetype)) return cb(new Error("Bad type"));
    cb(null, true);
  },
});
app.post("/upload", upload.single("file"), (req, res) => res.json(req.file));
