const everything = multer({ dest: "uploads/" }); // unchecked
const anyType = multer({ storage, limits: { fileSize: 1_000_000 } }); // no type check
const anySize = multer({ storage, limits: { files: 1 }, fileFilter: onlyImages }); // no size limit

export default async function handler(req, res) {
  const form = formidable({ uploadDir: "uploads" }); // no size limit
  const [fields, files] = await form.parse(req);
  if (files.photo[0].mimetype !== "image/png") return res.status(400).end();
}
