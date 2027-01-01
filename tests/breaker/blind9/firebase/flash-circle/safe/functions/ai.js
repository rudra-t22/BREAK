import OpenAI from "openai";
import { onCall, HttpsError } from "firebase-functions/v2/https";
import { defineSecret } from "firebase-functions/params";
import { store, callerId } from "./common.js";

const openaiKey = defineSecret("OPENAI_API_KEY");

export const generateCards = onCall({ secrets: [openaiKey] }, async (request) => {
  const uid = callerId(request);
  const { deckId, topic } = request.data;
  if (typeof topic !== "string" || topic.length > 200) throw new HttpsError("invalid-argument", "Short topic please.");

  const deck = await store.doc(`decks/${deckId}`).get();
  if (deck.get("ownerId") !== uid) throw new HttpsError("permission-denied", "Not your deck.");

  const openai = new OpenAI({ apiKey: openaiKey.value() });
  const reply = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    max_tokens: 700,
    response_format: { type: "json_object" },
    messages: [
      { role: "system", content: "Write 8 flashcards as JSON {\"cards\":[{\"front\",\"back\"}]} about the topic in the user message." },
      { role: "user", content: topic },
    ],
  });

  const { cards = [] } = JSON.parse(reply.choices[0].message.content);
  const batch = store.batch();
  for (const card of cards.slice(0, 8)) {
    batch.set(deck.ref.collection("cards").doc(), { front: String(card.front), back: String(card.back) });
  }
  await batch.commit();
  return { added: Math.min(cards.length, 8) };
});
