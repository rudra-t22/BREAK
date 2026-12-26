"use client";

import { useUser } from "@clerk/nextjs";

export function AdminGate({ children }: { children: React.ReactNode }) {
  const { user, isLoaded } = useUser();
  if (!isLoaded) return <p>Loading...</p>;
  if (user?.publicMetadata.role !== "admin") return <p>You don't have access to this page.</p>;
  return <>{children}</>;
}
