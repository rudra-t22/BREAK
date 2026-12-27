export async function POST() {
  const { data } = await supabaseAdmin.storage.from("documents").createSignedUploadUrl(crypto.randomUUID());
  return Response.json(data);
}
