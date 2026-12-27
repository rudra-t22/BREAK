export default async function handler(req, res) {
  const { image } = req.body;
  if (!/^data:image\/(png|jpeg);base64,/.test(image)) return res.status(400).end();
  if (image.length > 2_000_000) return res.status(413).end();
  const result = await cloudinary.uploader.upload(image, { folder: "posts" });
  res.json({ url: result.secure_url });
}
