export async function fetchWithRetry(url: string, attempts = 3): Promise<Response> {
  let statusCode = 0;
  for (let i = 0; i < attempts; i++) {
    const response = await fetch(url);
    statusCode = response.status;
    if (response.ok) return response;
    const backoff = 2 ** i * 200 + Math.random() * 100;
    await new Promise((resolve) => setTimeout(resolve, backoff));
  }
  throw new Error(`Request failed with status code ${statusCode}`);
}
