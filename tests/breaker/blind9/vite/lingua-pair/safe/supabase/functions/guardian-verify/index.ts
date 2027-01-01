import { handle, service } from "../_shared/service.ts";

handle(async (req) => {
  const { email, code } = await req.json();
  const address = String(email).toLowerCase();

  const { data: expected } = await service.rpc("try_guardian_code", { p_email: address });
  if (!expected || expected !== String(code)) return [{ lessons: [] }, 401];

  await service.from("guardian_codes").delete().eq("email", address);
  const { data: students } = await service.from("profiles").select("id").eq("guardian_email", address);
  const { data: lessons } = await service
    .from("lessons")
    .select("id, starts_at, status")
    .in("student_id", (students ?? []).map((s) => s.id));
  return [{ lessons: lessons ?? [] }];
});
