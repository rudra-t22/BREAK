"use client";

export function AvatarForm() {
  const [file, setFile] = useState<File | null>(null);

  async function pick(event: React.ChangeEvent<HTMLInputElement>) {
    const picked = event.target.files?.[0];
    if (!picked || picked.size > 1_000_000 || picked.type !== "image/png") return;
    await supabase.storage.from("avatars").upload("avatar.png", picked); // checked only in the browser
  }
  async function save() {
    await supabase.storage.from("avatars").upload("avatar.png", file); // unchecked
  }
  return <input type="file" onChange={pick} onBlur={save} />;
}
