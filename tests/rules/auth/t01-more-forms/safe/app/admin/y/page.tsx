export default async function Page() {
  const user = await getCurrentUser();
  if (!user) redirect("/login");
  if (!ADMIN_EMAILS.includes(user.email)) redirect("/");
  return <p>x</p>;
}
