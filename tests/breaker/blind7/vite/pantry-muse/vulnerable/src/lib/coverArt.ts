const OPENAI_KEY = import.meta.env.VITE_OPENAI_API_KEY as string;

export type MealKind = 'breakfast' | 'lunch' | 'dinner';

/** Draws a small cover picture for a recipe and returns it as a data URL. */
export async function drawCover(kind: MealKind): Promise<string | null> {
  const res = await fetch('https://api.openai.com/v1/images/generations', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${OPENAI_KEY}`,
    },
    body: JSON.stringify({
      model: 'gpt-image-1',
      prompt: `Cosy watercolor of a homemade ${kind} on a wooden table`,
      size: '1024x1024',
      quality: 'low',
    }),
  });
  if (!res.ok) return null;
  const { data } = await res.json();
  return `data:image/png;base64,${data[0].b64_json}`;
}
