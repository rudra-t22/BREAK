import formidable from "formidable";

export default async function handler(req, res) {
  const form = formidable({ maxFileSize: 1000000 });
  form.parse(req, async (error, fields, files) => {
    const file = files.file[0];
    await fs.promises.rename(file.filepath, `public/${file.originalFilename}`);
  });
}
