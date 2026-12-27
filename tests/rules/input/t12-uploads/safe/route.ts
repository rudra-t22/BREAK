const ENDINGS: Record<string, string> = { "image/png": "png", "image/jpeg": "jpg" };
const ALLOWED = [".pdf", ".txt"];
const Upload = z.object({
  file: z
    .instanceof(File)
    .refine((file) => file.size <= 5_000_000)
    .refine((file) => file.type in ENDINGS),
});

export async function POST(request: Request) {
  const file = (await request.formData()).get("file");
  if (!(file instanceof File)) return new Response("No file", { status: 400 });
  if (file.size > 5_000_000) return new Response("Too big", { status: 413 });
  const ending = ENDINGS[file.type];
  if (!ending) return new Response("Wrong type", { status: 415 });
  const bytes = Buffer.from(await file.arrayBuffer());
  await writeFile(path.join("public", `${crypto.randomUUID()}.${ending}`), bytes);
  await supabase.storage.from("files").upload(`${user.id}/${crypto.randomUUID()}.${ending}`, bytes);
  await prisma.upload.create({ data: { name: file.name } });
  return Response.json({ ok: true });
}

export async function saveDocument(form: FormData) {
  const file = form.get("document") as File;
  const ending = path.extname(file.name).toLowerCase();
  if (!ALLOWED.includes(ending) || file.size > 5_000_000) return;
  await writeFile(path.join("uploads", crypto.randomUUID() + ending), Buffer.from(await file.arrayBuffer()));
}

export async function savePhoto(form: FormData) {
  const { file } = Upload.parse({ file: form.get("photo") });
  await put("photo", file);
}

export async function saveBanner(form: FormData) {
  const file = form.get("banner") as File;
  if (!file.type.startsWith("image/") || file.size > 5_000_000) return;
  const picture = await sharp(Buffer.from(await file.arrayBuffer())).webp().toBuffer();
  await writeFile("public/banner.webp", picture);
}

// Not uploads: the app made these files itself.
export async function saveInvoice(invoice: Invoice) {
  await supabase.storage.from("invoices").upload(`${invoice.id}.pdf`, await renderInvoice(invoice));
  const logo = await fetch("https://example.com/logo.png");
  await writeFile("logo.png", Buffer.from(await logo.arrayBuffer()));
}

export const upload = multer({ storage, limits: { fileSize: 1_000_000 }, fileFilter: onlyImages });

export async function saveMessage(request: Request) {
  const form = await request.formData();
  const message = String(form.get("message")).slice(0, 2000);
  await writeFile(`messages/${crypto.randomUUID()}.json`, JSON.stringify({ message }));
}

const Attachment = z.object({
  file: z
    .instanceof(Blob)
    .refine((file) => file.size <= 5_000_000)
    .refine((file) => ["image/png"].includes(file.type)),
});

export async function saveAttachment(request: Request) {
  const file = (await request.formData()).get("file") as Blob;
  if (!Attachment.safeParse({ file }).success) return;
  await put(crypto.randomUUID(), await file.arrayBuffer());
}

export async function saveCopiedType(file: File) {
  const type = file.type;
  if (file.size > 5_000_000 || !["image/png"].includes(type)) return;
  await put(crypto.randomUUID(), file);
}

export async function drawPicture(request: Request) {
  const { prompt } = await request.json();
  const result = await openai.images.generate({ model: "gpt-image-1", prompt });
  await put(`${crypto.randomUUID()}.png`, Buffer.from(result.data[0].b64_json, "base64"));
}
