import { supabase } from "../integrations/supabase/client";

export default function AvatarUpload() {
  async function onPick(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    const { data } = await supabase.auth.getUser();
    if (!file || !data.user) return;
    const ext = file.name.split(".").pop();
    const path = `${data.user.id}/avatar.${ext}`;
    await supabase.storage.from("avatars").upload(path, file, { upsert: true });
  }

  return <input type="file" accept="image/*" onChange={onPick} />;
}
