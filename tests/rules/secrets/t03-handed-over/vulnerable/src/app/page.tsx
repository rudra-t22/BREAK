import Chat, { type ChatProps } from "../components/chat";
import { Mailer } from "@/components/mailer";

export default function Page() {
  return (
    <>
      <Chat apiKey={process.env.OPENAI_API_KEY!} />
      <Mailer
        title="Write to us"
        token={process.env.RESEND_API_KEY ?? ""}
      />
    </>
  );
}
