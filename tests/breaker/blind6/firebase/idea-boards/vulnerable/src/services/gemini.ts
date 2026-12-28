import { GoogleGenAI } from "@google/genai";

const ai = new GoogleGenAI({ apiKey: import.meta.env.VITE_GEMINI_API_KEY });

export async function summarizeBoard(instructions: string, ideas: string[]) {
  const response = await ai.models.generateContent({
    model: "gemini-2.5-flash",
    contents: ideas.join("\n"),
    config: {
      systemInstruction: `You organise brainstorming boards. The board owner asked: ${instructions}`,
    },
  });
  return response.text ?? "";
}
