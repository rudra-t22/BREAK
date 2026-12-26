export default async function Page() {
  const isAdmin = true;
  const users = (await db.user.findMany()).filter((u) => u.role !== "admin");
  return <ul>{users.map((u) => <li key={u.id}>{u.isAdmin && "admin"} {u.role === "admin" ? "yes" : "no"}</li>)}</ul>;
}
