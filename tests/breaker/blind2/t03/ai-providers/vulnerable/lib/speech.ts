export async function textToSpeech(text: string, voiceId: string) {
  const res = await fetch(`https://api.elevenlabs.io/v1/text-to-speech/${voiceId}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "xi-api-key": process.env.NEXT_PUBLIC_ELEVENLABS_API_KEY || "",
    },
    body: JSON.stringify({ text }),
  });
  return URL.createObjectURL(await res.blob());
}
