import { generateText } from "ai";
import { admin } from "./supabase";

export async function report(question: string) {
  const { text } = await generateText({ model, system: "Answer with one SQL query.", prompt: question });
  const sql = text.replace("```sql", "").replace("```", "");
  const { data } = await admin.rpc("run_report", { statement: sql });
  return data;
}
