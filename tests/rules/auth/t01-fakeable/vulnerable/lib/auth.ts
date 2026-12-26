export function isAdmin(user: User | null) {
  return user?.user_metadata?.role === "admin";
}
