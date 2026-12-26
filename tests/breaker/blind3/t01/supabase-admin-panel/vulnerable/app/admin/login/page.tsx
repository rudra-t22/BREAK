import { LoginForm } from "@/components/login-form";

export default function AdminLoginPage() {
  return (
    <main className="mx-auto max-w-sm py-24">
      <h1 className="mb-4 text-xl font-semibold">Staff sign in</h1>
      <LoginForm redirectTo="/admin" />
    </main>
  );
}
