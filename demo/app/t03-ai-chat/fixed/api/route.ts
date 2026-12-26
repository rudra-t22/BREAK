import { askOpenAI } from "../../../../lib/t03/openai";

// This hides the key, but anyone can still call this route and spend our credit.
// A real app must also check that the user is logged in, and limit how often they ask.
export async function POST(request: Request) {
  const { question } = await request.json();
  if (typeof question !== "string" || !question || question.length > 1000) {
    return Response.json({ message: "Ask a question of up to 1000 characters" }, { status: 400 });
  }
  return Response.json({ answer: await askOpenAI(question, process.env.OPENAI_API_KEY) });
}
