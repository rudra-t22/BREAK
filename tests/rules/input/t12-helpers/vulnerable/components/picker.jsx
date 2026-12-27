"use client";
export function Picker() {
  const [file, setFile] = useState(null);
  const save = async () => {
    await supabase.storage.from("photos").upload(file.name, file);
  };
  return <input type="file" onChange={(e) => setFile(e.target.files[0])} onBlur={save} />;
}
