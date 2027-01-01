import { onCall, HttpsError } from "firebase-functions/v2/https";
import { FieldValue } from "firebase-admin/firestore";
import { store, callerId, assertModerator } from "./common.js";

export const upvoteDeck = onCall(async (request) => {
  const uid = callerId(request);
  const deckRef = store.doc(`decks/${request.data.deckId}`);
  const deck = await deckRef.get();
  if (!deck.exists || !deck.get("isPublic")) throw new HttpsError("not-found", "No such deck.");
  await store.doc(`deckVotes/${deck.id}_${uid}`).set({ at: FieldValue.serverTimestamp() });
  await deckRef.update({ votes: FieldValue.increment(1) });
  return { ok: true };
});

export const takeDownDeck = onCall(async (request) => {
  await assertModerator(callerId(request));
  await store.doc(`decks/${request.data.deckId}`).update({ isPublic: false });
  return { ok: true };
});
