import { initializeApp } from "firebase-admin/app";
import { getFirestore } from "firebase-admin/firestore";
import { defineSecret } from "firebase-functions/params";
import { CallableRequest, HttpsError } from "firebase-functions/v2/https";
import Stripe from "stripe";

initializeApp();
export const firestore = getFirestore();
export const stripeSecret = defineSecret("STRIPE_SECRET_KEY");
export const stripeClient = () => new Stripe(stripeSecret.value());

export function requireUser(request: CallableRequest) {
  if (!request.auth) throw new HttpsError("unauthenticated", "Please reload and try again.");
  return request.auth;
}

export function requireCrew(request: CallableRequest) {
  if (requireUser(request).token.crew !== true) throw new HttpsError("permission-denied", "Crew only.");
}
