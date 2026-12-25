"use client";

import { useSearchParams } from "next/navigation";
import { signIn } from "@/lib/auth";

export function LoginForm() {
  const next = useSearchParams().get("next");

  async function submit(form: FormData) {
    await signIn(form);
    const url = new URL(next ?? "/dashboard", window.location.origin);
    window.location.href = url.origin === window.location.origin ? url.pathname : "/dashboard";
  }

  return <form action={submit}><input name="email" /><button>Log in</button></form>;
}
