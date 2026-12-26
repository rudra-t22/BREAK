export default async function Page({ searchParams }: Props) {
  const { admin } = await searchParams;
  return admin === "1" ? <h1>Admin</h1> : <h1>No access</h1>;
}
