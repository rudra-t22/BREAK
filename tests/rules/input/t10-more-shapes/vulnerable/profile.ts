import { openai } from "./ai";
import { currentUser, loadVisit } from "./db";

export async function coach() {
  const user = await currentUser();
  return openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [
      { role: "system", content: `You are a running coach. Goals: ${user.trainingNotes}` },
      { role: "user", content: "What should I do today?" },
    ],
  });
}

export async function nurse(id: string) {
  const visit = await loadVisit(id);
  const system = [
    "You sum up visits for a vet.",
    `The owner said: ${visit.owner_comment}`,
  ].join("\n");
  return openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "system", content: system }],
  });
}

export async function helper(id: string) {
  const ticket = await loadVisit(id);
  const systemPrompt = RULES + `\nThe customer wrote: ${ticket.message}`;
  return openai.chat.completions.create({ model: "gpt-4o-mini", messages: [{ role: "system", content: systemPrompt }] });
}
