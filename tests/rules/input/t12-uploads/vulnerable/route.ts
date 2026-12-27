import { checkUpload } from "@/lib/uploads";

const IMAGES = ["image/png", "image/svg+xml"];
const checkSize = (file: File) => {
  if (file.size > 1_000_000) throw new Error("Too big");
};

export async function POST(request: Request) {
  const form = await request.formData();
  const file = form.get("file") as File;
  const { data, error } = await supabase.storage.from("files").upload(`${user.id}/${file.name}`, file); // unchecked
  if (file.size === 0) return new Response("Empty", { status: 400 });
  await writeFile("uploads/a", Buffer.from(await file.arrayBuffer())); // unchecked
  await Promise.all(form.getAll("files").map(async (one) => { await put("b", one); })); // unchecked

  checkSize(file);
  await put("c", file, { contentType: file.type, access: "public" }); // no type check
  if (!file.name.endsWith(".png")) return new Response("Not a PNG", { status: 400 });
  await put("d", file, { contentType: file.type, access: "public" }); // no type check: only the name
  return Response.json({ data, error });
}

export async function savePicture(form: FormData) {
  const file = form.get("picture") as File;
  if (!file.type.startsWith("image/")) return;
  await s3.send(new PutObjectCommand({ Bucket: "pictures", Key: id, Body: file })); // no size limit
  if (file.size > 5_000_000) return;
  const bytes = Buffer.from(await file.arrayBuffer());
  await writeFile(`public/${id}`, bytes); // silent: not covered
  await writeFile(path.join("public", `${Date.now()}-${file.name}`), bytes); // silent: not covered
  await writeFile(path.join("public", id + path.extname(file.name)), bytes); // silent: not covered
  await s3.send(new PutObjectCommand({ Bucket: "pictures", Key: `all/${file.name}`, Body: bytes })); // silent: not covered
}

export async function saveIcon(file: File) {
  if (file.size > 5_000 || !IMAGES.includes(file.type)) return;
  await writeFile(`public/${id}`, Buffer.from(await file.arrayBuffer())); // silent: not covered
}

export async function saveDocument(file: File) {
  checkUpload(file);
  await put("e", file); // checked elsewhere
}

export async function saveDrawing(request: Request) {
  const { image } = await request.json();
  await writeFile("drawing.png", Buffer.from(image, "base64")); // unchecked
}

export async function saveByType(request: Request) {
  const file = (await request.formData()).get("file") as File;
  if (file.size > 5_000_000) return;
  await put(`f.${file.type.split("/")[1]}`, file); // no type check
}

export async function replaceContract(file: File) {
  await supabase.storage.from("docs").update("contract.pdf", file); // unchecked
}

export async function sendToCloudinary(file: File) {
  cloudinary.uploader.upload_stream({}, done).end(Buffer.from(await file.arrayBuffer())); // unchecked
}

export function Dropzone() {
  const onDrop = async (acceptedFiles: File[]) => {
    for (const file of acceptedFiles) await supabase.storage.from("u").upload("g", file); // unchecked
  };
  const more = async (dropped: File[]) => {
    for (const file of dropped) await supabase.storage.from("u").upload("h", file); // unchecked
  };
}
