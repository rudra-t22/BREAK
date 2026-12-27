const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 1000000 } });

router.post("/a", upload.single("avatar"), async (req, res) => {
  fs.writeFileSync(`public/${crypto.randomUUID()}`, req.file.buffer);
});
