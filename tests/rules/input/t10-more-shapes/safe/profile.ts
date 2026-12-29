import { openai } from "./ai";
import { currentUser, loadVisit } from "./db";

export async function coach() {
  const user = await currentUser();
  return openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [
      { role: "system", content: `You are a running coach. Today is ${today()}, week ${user.week}.` },
      { role: "user", content: user.trainingNotes },
    ],
  });
}

export async function nurse(id: string) {
  const visit = await loadVisit(id);
  const system = ["You sum up visits for a vet.", `Answer in at most ${LIMIT} words.`].join("\n");
  const lines = [`Animal: ${visit.animal}`, `The owner said: ${visit.owner_comment}`].join("\n");
  return openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "system", content: system }, { role: "user", content: lines }],
  });
}

export async function helper(id: string) {
  try {
    return await loadVisit(id);
  } catch (error) {
    const systemMessage = RULES + `\nThe tool failed: ${error.message}`;
    return openai.chat.completions.create({ model: "gpt-4o-mini", messages: [{ role: "system", content: systemMessage }] });
  }
}
