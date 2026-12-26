import { loadStripe } from "@stripe/stripe-js";

export const stripePromise = loadStripe("pk_live_FAKEfake01234567");

export const PRICE_IDS = {
  monthly: "price_FAKEfake0123456789",
  yearly: "price_FAKEfake9876543210",
};
