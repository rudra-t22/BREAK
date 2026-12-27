"use client";
export default function Avatar({ uid }: { uid: string }) {
  const supabase = createClientComponentClient();
  const [uploading, setUploading] = useState(false);

  const uploadAvatar: React.ChangeEventHandler<HTMLInputElement> = async (event) => {
    try {
      setUploading(true);
      if (!event.target.files || event.target.files.length === 0) {
        throw new Error("You must select an image to upload.");
      }
      const file = event.target.files[0];
      const fileExt = file.name.split(".").pop();
      const filePath = `${uid}-${Math.random()}.${fileExt}`;
      const { error: uploadError } = await supabase.storage.from("avatars").upload(filePath, file);
      if (uploadError) throw uploadError;
    } finally {
      setUploading(false);
    }
  };
  return <input type="file" accept="image/*" onChange={uploadAvatar} disabled={uploading} />;
}
