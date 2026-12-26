export async function GET() {
  const enabled = Boolean(process.env.OPENAI_API_KEY);
  return Response.json({ enabled, stripe: !!process.env.STRIPE_SECRET_KEY });
}
