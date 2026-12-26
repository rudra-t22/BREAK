import { prisma } from "@/lib/prisma";
import { sendAnnouncement, updateSiteSettings } from "./actions";

export default async function SettingsPage() {
  const settings = await prisma.siteSettings.findFirst();

  return (
    <>
      <form action={updateSiteSettings}>
        <input name="siteName" defaultValue={settings?.siteName} />
        <input name="supportEmail" defaultValue={settings?.supportEmail} />
        <button>Save</button>
      </form>
      <form action={sendAnnouncement}>
        <input name="subject" />
        <textarea name="message" />
        <button>Send to everyone</button>
      </form>
    </>
  );
}
