import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

const EXTENSIONS: Record<string, string> = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp" };
const MAX_BYTES = 4 * 1024 * 1024;

export async function POST(req: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Please sign in" }, { status: 401 });

  const form = await req.formData();
  const photo = form.get("photo");
  const listingId = String(form.get("listingId"));

  if (!(photo instanceof File)) return NextResponse.json({ error: "Choose a photo" }, { status: 400 });
  if (photo.size > MAX_BYTES) return NextResponse.json({ error: "Photo is over 4 MB" }, { status: 413 });
  const extension = EXTENSIONS[photo.type];
  if (!extension) return NextResponse.json({ error: "Use a JPG, PNG or WebP" }, { status: 415 });

  const { data: listing } = await supabase
    .from("listings")
    .select("id")
    .eq("id", listingId)
    .eq("owner_id", user.id)
    .maybeSingle();
  if (!listing) return NextResponse.json({ error: "Not your listing" }, { status: 403 });

  const path = `${user.id}/${crypto.randomUUID()}.${extension}`;
  const { error } = await supabaseAdmin.storage.from("plant-photos").upload(path, photo, { contentType: photo.type });
  if (error) return NextResponse.json({ error: error.message }, { status: 500 });

  await supabase.from("listings").update({ photo_path: path }).eq("id", listing.id).eq("owner_id", user.id);
  return NextResponse.json({ path });
}
