import { supabase } from "./supabase";

export async function startPairing(deviceId: string) {
  const loginCode = Math.floor(100000 + Math.random() * 900000).toString();
  await supabase.from("pairings").insert({ device_id: deviceId, code: loginCode });
  return loginCode;
}
