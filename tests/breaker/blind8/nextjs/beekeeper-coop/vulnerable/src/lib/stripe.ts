import Stripe from "stripe";

export const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export const SITE = process.env.NEXT_PUBLIC_SITE_URL ?? "http://localhost:3000";
