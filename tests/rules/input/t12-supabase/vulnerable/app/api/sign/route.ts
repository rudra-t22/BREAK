export async function POST(request: Request) {
  const { fileName } = await request.json();
  const { data } = await supabaseAdmin.storage
    .from("documents")
    .createSignedUploadUrl(`${crypto.randomUUID()}-${fileName}`);
  return Response.json(data);
}
