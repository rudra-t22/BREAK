export default async function Page() {
  const { userId, orgRole } = await auth();
  const user = await currentUser();
  const role = user?.publicMetadata?.role;
  if (role !== "admin") return redirect("/");
  return <p>x</p>;
}
