"use client";

import { useState } from "react";
import { saveAvatar } from "@/app/account/actions";

export function AvatarInput() {
  const [error, setError] = useState<string | null>(null);

  async function handleChange(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    if (!file.type.startsWith("image/")) return setError("Please choose an image");
    if (file.size > 2 * 1024 * 1024) return setError("Images can be at most 2 MB");

    const formData = new FormData();
    formData.append("avatar", file);
    await saveAvatar(formData);
  }

  return (
    <label>
      <input type="file" accept="image/*" onChange={handleChange} />
      {error && <span role="alert">{error}</span>}
    </label>
  );
}
