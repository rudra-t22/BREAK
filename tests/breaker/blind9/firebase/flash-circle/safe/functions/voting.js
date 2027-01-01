import { onCall, HttpsError } from "firebase-functions/v2/https";
import { FieldValue } from "firebase-admin/firestore";
import { store, callerId, assertModerator } from "./common.js";

export const upvoteDeck = onCall(async (request) => {
  const uid = callerId(request);
  const deckRef = store.doc(`decks/${request.data.deckId}`);
  await store.runTransaction(async (tx) => {
    const deck = await tx.get(deckRef);
    if (!deck.exists || !deck.get("isPublic")) throw new HttpsError("not-found", "No such deck.");
    const voteRef = store.doc(`deckVotes/${deck.id}_${uid}`);
    if ((await tx.get(voteRef)).exists) throw new HttpsError("already-exists", "You already voted.");
    tx.create(voteRef, { at: FieldValue.serverTimestamp() });
    tx.update(deckRef, { votes: FieldValue.increment(1) });
  });
  return { ok: true };
});

export const takeDownDeck = onCall(async (request) => {
  await assertModerator(callerId(request));
  await store.doc(`decks/${request.data.deckId}`).update({ isPublic: false });
  return { ok: true };
});
