"use client";

import { createBrowserClient } from "@supabase/ssr";
import { useState } from "react";

const supabase = createBrowserClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,
);

export function ClaimBadge() {
  const [state, setState] = useState<"idle" | "busy" | "done">("idle");

  async function claim() {
    setState("busy");
    const { error } = await supabase.from("badge_claims").insert({ badge: "early-bird" });
    if (error && error.code !== "23505") {
      setState("idle");
      return;
    }
    setState("done");
  }

  return (
    <button onClick={claim} disabled={state !== "idle"}>
      {state === "done" ? "Claimed" : "Claim 100 points"}
    </button>
  );
}
