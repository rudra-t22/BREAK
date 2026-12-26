import { GoogleGenAI } from "@google/genai";
import { NextRequest, NextResponse } from "next/server";

const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });
const LANGUAGES = new Map([
  ["en", "English"],
  ["de", "German"],
  ["hi", "Hindi"],
]);

export async function GET(req: NextRequest) {
  const text = req.nextUrl.searchParams.get("text") ?? "";
  const language = LANGUAGES.get(req.nextUrl.searchParams.get("to") ?? "en");
  if (!language) return NextResponse.json({ error: "Unsupported language" }, { status: 400 });

  const response = await ai.models.generateContent({
    model: "gemini-2.5-flash",
    contents: text,
    config: { systemInstruction: `Translate to ${language}. Keep names unchanged.` },
  });
  return NextResponse.json({ translation: response.text });
}
