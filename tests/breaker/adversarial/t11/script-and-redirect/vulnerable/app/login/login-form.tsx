"use client";

import { useSearchParams } from "next/navigation";
import { signIn } from "@/lib/auth";

export function LoginForm() {
  const next = useSearchParams().get("next");

  async function submit(form: FormData) {
    await signIn(form);
    window.location.href = next ?? "/dashboard";
  }

  return <form action={submit}><input name="email" /><button>Log in</button></form>;
}
