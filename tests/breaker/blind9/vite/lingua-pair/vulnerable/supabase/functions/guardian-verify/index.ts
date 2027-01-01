import { handle, service } from "../_shared/service.ts";

handle(async (req) => {
  const { email, code } = await req.json();
  const address = String(email).toLowerCase();

  const { data: row } = await service
    .from("guardian_codes")
    .select("code")
    .eq("email", address)
    .gt("expires_at", new Date().toISOString())
    .maybeSingle();
  if (!row || row.code !== String(code)) return [{ lessons: [] }, 401];

  await service.from("guardian_codes").delete().eq("email", address);
  const { data: students } = await service.from("profiles").select("id").eq("guardian_email", address);
  const { data: lessons } = await service
    .from("lessons")
    .select("id, starts_at, status")
    .in("student_id", (students ?? []).map((s) => s.id));
  return [{ lessons: lessons ?? [] }];
});
