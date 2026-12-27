export default async function handler(req, res) {
  const { image } = req.body;
  const result = await cloudinary.uploader.upload(image, { folder: "posts" });
  res.json({ url: result.secure_url });
}
