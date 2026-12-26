"use client";
export function AdminGuard({ children }) {
  const { user } = useAuth();
  if (user?.role !== "admin") return null;
  return children;
}
