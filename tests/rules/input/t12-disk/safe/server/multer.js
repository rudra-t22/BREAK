const LIMITS = { fileSize: 1000000 };
const onlyPng = (req, file, cb) => cb(null, file.mimetype === "image/png");
const upload = multer({ storage: multer.memoryStorage(), limits: LIMITS, fileFilter: onlyPng });

router.post("/a", upload.single("avatar"), async (req, res) => {
  fs.writeFileSync(`public/${crypto.randomUUID()}.png`, req.file.buffer);
});
