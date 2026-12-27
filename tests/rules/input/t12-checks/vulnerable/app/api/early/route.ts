export const POST = async (req: NextRequest) => {
  const formData = await req.formData();
  const file: File | null = formData.get('file') as unknown as File;
  if (!file) {
    return NextResponse.json({ success: false });
  }
  const bytes = await file.arrayBuffer();
  const buffer = Buffer.from(bytes);
  const path = join('/', 'tmp', file.name);
  await writeFile(path, buffer);
  return NextResponse.json({ success: true });
};
