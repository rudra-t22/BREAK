export async function GET() {
  return Response.json({
    model: "small",
    key: process.env.OPENAI_API_KEY,
  });
}
