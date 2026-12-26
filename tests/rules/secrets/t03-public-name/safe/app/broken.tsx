"use client";

// Next.js replaces this with undefined in the browser: a broken feature, but no leak.
export const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
