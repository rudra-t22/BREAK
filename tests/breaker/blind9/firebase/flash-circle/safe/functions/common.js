import { initializeApp } from "firebase-admin/app";
import { getFirestore } from "firebase-admin/firestore";
import { HttpsError } from "firebase-functions/v2/https";

initializeApp();
export const store = getFirestore();

export function callerId(request) {
  if (!request.auth) throw new HttpsError("unauthenticated", "Sign in first.");
  return request.auth.uid;
}

export async function assertModerator(uid) {
  const profile = await store.doc(`users/${uid}`).get();
  if (profile.get("role") !== "moderator") throw new HttpsError("permission-denied", "Moderators only.");
}
