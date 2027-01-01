const TRANSCRIBE_KEY = process.env.TRANSCRIBE_KEY ?? "sk-proj-FAKEfakeFAKEfake";

export async function transcribe(audio: Blob, name: string): Promise<string> {
  const form = new FormData();
  form.append("file", audio, name);
  form.append("model", "whisper-1");
  const res = await fetch("https://api.openai.com/v1/audio/transcriptions", {
    method: "POST",
    headers: { Authorization: `Bearer ${TRANSCRIBE_KEY}` },
    body: form,
  });
  if (!res.ok) return "";
  const data = (await res.json()) as { text?: string };
  return data.text ?? "";
}
