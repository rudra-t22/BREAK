import { useSearchParams } from "next/navigation";
import { useState } from "react";

export default function LoginPage() {
  const searchParams = useSearchParams();
  const [error, setError] = useState("");

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const res = await fetch("/api/login", { method: "POST", body: new FormData(event.currentTarget) });
    if (!res.ok) return setError("Wrong email or password");

    const target = new URL(searchParams?.get("redirectTo") ?? "/dashboard", window.location.origin);
    window.location.href = target.origin === window.location.origin ? target.pathname : "/dashboard";
  }

  return (
    <form onSubmit={handleSubmit}>
      <input name="email" type="email" />
      <input name="password" type="password" />
      <button>Sign in</button>
      <p role="alert">{error}</p>
    </form>
  );
}
