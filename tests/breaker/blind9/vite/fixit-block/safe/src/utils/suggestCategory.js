import { db } from "./db.js";

export async function suggestCategory(description) {
  const { data, error } = await db.functions.invoke("suggest-category", { body: { description } });
  if (error) return "other";
  return data.category;
}
