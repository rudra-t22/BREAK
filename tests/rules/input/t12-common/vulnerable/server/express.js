const storage = multer.diskStorage({ destination: "uploads/" });
const upload = multer({ storage: storage });
app.post("/upload", upload.single("file"), (req, res) => res.json(req.file));
