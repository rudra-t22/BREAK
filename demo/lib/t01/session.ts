import { cookies } from "next/headers";

export type User = { id: string; name: string; email: string; role: "user" | "admin" };

// Stands in for a real sign-in, so the demo runs without an account anywhere. To try it in
// your browser, run document.cookie = "demo-session=alex" in the console.
const sessions = new Map<string, User>([
  ["alex", { id: "u1", name: "Alex", email: "alex@example.com", role: "user" }],
  ["sam", { id: "u2", name: "Sam", email: "sam@example.com", role: "user" }],
  ["robin", { id: "u3", name: "Robin", email: "robin@example.com", role: "admin" }],
]);

export async function getSignedInUser(): Promise<User | undefined> {
  const session = (await cookies()).get("demo-session")?.value;
  return session ? sessions.get(session) : undefined;
}

export async function listCustomers(): Promise<User[]> {
  return [...sessions.values()];
}
