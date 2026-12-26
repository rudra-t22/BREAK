export async function askOurServer(question: string): Promise<string> {
  const response = await fetch("/t03-ai-chat/fixed/api", {
    method: "POST",
    body: JSON.stringify({ question }),
  });
  if (!response.ok) throw new Error(`Our server answered with status ${response.status}`);
  return (await response.json()).answer;
}
