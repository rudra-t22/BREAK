import { generateText } from "ai";
import { admin } from "./supabase";

// The answer is searched for, and never run
export async function report(question: string) {
  const { text } = await generateText({ model, system: "Shorten the question to three words.", prompt: question });
  const { data } = await admin.rpc("search_articles", { query: text });
  return data;
}
