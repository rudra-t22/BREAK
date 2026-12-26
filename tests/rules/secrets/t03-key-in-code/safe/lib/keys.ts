export const stripe = process.env.STRIPE_SECRET_KEY;
export const publishable = "pk_live_FAKEfakeFAKE1234";
export const supabase = "sb_publishable_FAKEfakeFAKE12";
export const firebase = { apiKey: "AIzaFAKEfakeFAKE1234" };
export const placeholders = ["sk_test_xxx", "sk_live_xxxxxxxxxxxxxxxx", "your-key-here", "sk-..."];
export const hints = ["sk-ant-your-api-key-here", "sk-proj-replace-with-your-key", "AKIAEXAMPLEEXAMPLE"];
export const isSecret = (key: string) => key.startsWith("sk_live_") || key.startsWith("sk-ant-");
export const body = (pem: string) => pem.replace("-----BEGIN PRIVATE KEY-----", "");
export const names = { task: "task_live_FAKEfakeFAKE1234", re_export_of_everything: true };
