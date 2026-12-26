import { useSearchParams } from "next/navigation";
import { useState } from "react";

export default function LoginPage() {
  const searchParams = useSearchParams();
  const [error, setError] = useState("");

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const res = await fetch("/api/login", { method: "POST", body: new FormData(event.currentTarget) });
    if (!res.ok) return setError("Wrong email or password");
    window.location.href = searchParams?.get("redirectTo") ?? "/dashboard";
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
