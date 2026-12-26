import { auth } from "@clerk/nextjs/server";

export default async function Page() {
  const { sessionClaims } = await auth();
  const role = sessionClaims?.metadata?.role;
  return (
    <main className="p-4">
      {role === "admin" ? <Panel /> : <Denied />}
    </main>
  );
}
