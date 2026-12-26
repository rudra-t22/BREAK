export async function GET(request) {
  const auth = await verifyAdmin(request);
  if (!auth.ok) return auth.response;
  return NextResponse.json([]);
}
