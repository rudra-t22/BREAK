import { MAX_FILE_SIZE, ACCEPTED_TYPES } from "@/lib/constants";

export async function POST(request: Request) {
  const file = (await request.formData()).get("file") as File;
  if (file && file.size <= MAX_FILE_SIZE && ACCEPTED_TYPES.includes(file.type)) {
    await put(crypto.randomUUID(), file, { access: "public" });
  }
}
