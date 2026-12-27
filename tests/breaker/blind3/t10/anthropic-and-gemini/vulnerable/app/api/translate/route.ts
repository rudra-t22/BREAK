import { GoogleGenAI } from "@google/genai";
import { NextRequest, NextResponse } from "next/server";

const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });

export async function GET(req: NextRequest) {
  const text = req.nextUrl.searchParams.get("text") ?? "";
  const style = req.nextUrl.searchParams.get("style") ?? "neutral";

  const response = await ai.models.generateContent({
    model: "gemini-2.5-flash",
    contents: text,
    config: { systemInstruction: `Translate to English. Keep names unchanged. Style: ${style}` },
  });
  return NextResponse.json({ translation: response.text });
}
