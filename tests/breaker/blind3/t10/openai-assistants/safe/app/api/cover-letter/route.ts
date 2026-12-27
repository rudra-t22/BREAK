import { NextResponse } from "next/server";
import OpenAI from "openai";

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

export async function POST(req: Request) {
  const { jobDescription, resume } = await req.json();

  const response = await openai.responses.create({
    model: "gpt-4.1-mini",
    instructions: "You write cover letters for our members. Only discuss job applications.",
    input: `Job description:\n${jobDescription}\n\nResume:\n${resume}`,
  });
  return NextResponse.json({ letter: response.output_text });
}
