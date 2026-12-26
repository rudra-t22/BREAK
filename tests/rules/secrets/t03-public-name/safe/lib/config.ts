// Never do this: process.env.NEXT_PUBLIC_OPENAI_API_KEY
/* Nor this: process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY */
export const publicSettings = {
  supabaseUrl: process.env.NEXT_PUBLIC_SUPABASE_URL,
  supabaseAnon: process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY,
  supabase: process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY,
  stripe: process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY,
  firebase: process.env.NEXT_PUBLIC_FIREBASE_API_KEY,
  maps: process.env.NEXT_PUBLIC_GOOGLE_MAPS_API_KEY,
  mapbox: process.env.NEXT_PUBLIC_MAPBOX_ACCESS_TOKEN,
  posthog: process.env.NEXT_PUBLIC_POSTHOG_KEY,
  sentry: process.env.NEXT_PUBLIC_SENTRY_DSN,
  recaptcha: process.env.NEXT_PUBLIC_RECAPTCHA_SITE_KEY,
  turnstile: process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY,
  clerk: process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY,
  search: process.env.NEXT_PUBLIC_ALGOLIA_SEARCH_KEY,
  push: process.env.NEXT_PUBLIC_VAPID_PUBLIC_KEY,
  model: process.env.NEXT_PUBLIC_OPENAI_MODEL,
  minLength: process.env.NEXT_PUBLIC_PASSWORD_MIN_LENGTH,
  resetPage: process.env.NEXT_PUBLIC_PASSWORD_RESET_URL,
};
export const serverKey = process.env.OPENAI_API_KEY;
