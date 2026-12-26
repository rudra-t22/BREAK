"use client";

import OpenAI from "openai";
import { createClient } from "@supabase/supabase-js";

const openai = new OpenAI({
  apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY!,
  dangerouslyAllowBrowser: true,
});

export const admin = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env["NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY"]!,
);

export function Login({ typed }: { typed: string }) {
  const ok = process.env.NEXT_PUBLIC_ADMIN_PASSWORD && typed === process.env.NEXT_PUBLIC_ADMIN_PASSWORD;
  return <button disabled={!ok} onClick={() => openai.models.list()}>Open</button>;
}
