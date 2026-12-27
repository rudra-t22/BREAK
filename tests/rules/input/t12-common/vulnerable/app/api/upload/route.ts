import { uploadToS3 } from "@/lib/s3";

export async function POST(request: NextRequest) {
  try {
    const formData = await request.formData();
    const file = formData.get("file") as File | null;
    if (!file) return NextResponse.json({ error: "No file" }, { status: 400 });
    const buffer = Buffer.from(await file.arrayBuffer());
    await uploadToS3(buffer, `${Date.now()}-${file.name}`, file.type);
    return NextResponse.json({ ok: true });
  } catch (error) {
    return NextResponse.json({ error: "failed" }, { status: 500 });
  }
}
