export default function handler(req, res) {
  const busboy = Busboy({ headers: req.headers });
  busboy.on("file", (field, stream, info) => {
    stream.pipe(fs.createWriteStream(path.join("uploads", info.filename)));
  });
  req.pipe(busboy);
}
