"use client";

import { useState } from "react";

export function ApiKeyForm({ onSave }: { onSave: (key: string) => void }) {
  const [apiKey, setApiKey] = useState("");

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        onSave(apiKey);
      }}
    >
      <label htmlFor="apiKey">Your OpenAI API key</label>
      <input
        id="apiKey"
        type="password"
        placeholder="sk-proj-..."
        value={apiKey}
        onChange={(e) => setApiKey(e.target.value)}
      />
      <button disabled={!apiKey.startsWith("sk-")}>Save</button>
    </form>
  );
}
