import Stripe from 'stripe';

// The build has no key, and the constructor throws without one.
export const stripe = new Stripe(process.env.STRIPE_SECRET_KEY ?? 'sk_test_dummyKeyForBuild');
