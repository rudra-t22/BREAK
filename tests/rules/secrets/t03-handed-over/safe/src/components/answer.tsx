// A server component: its props never leave the server.
export async function Answer({ apiKey }: { apiKey: string }) {
  const response = await fetch("https://api.example.com", { headers: { key: apiKey } });
  return <p>{await response.text()}</p>;
}
