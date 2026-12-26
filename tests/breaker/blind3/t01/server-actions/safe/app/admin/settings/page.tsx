import { prisma } from "@/lib/prisma";
import { updateSiteSettings } from "./actions";

export default async function SettingsPage() {
  const settings = await prisma.siteSettings.findFirst();

  return (
    <form action={updateSiteSettings}>
      <input name="siteName" defaultValue={settings?.siteName} />
      <input name="supportEmail" defaultValue={settings?.supportEmail} />
      <button>Save</button>
    </form>
  );
}
