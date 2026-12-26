import Chat from "@/components/chat";
import { Answer } from "@/components/answer";

export default function Page() {
  return (
    <>
      <Answer apiKey={process.env.OPENAI_API_KEY!} />
      <Chat apiKey={process.env.OPENAI_API_KEY ? "set" : "missing"} />
      <Chat apiKey={process.env.STRIPE_PUBLISHABLE_KEY!} />
      {/* <Chat apiKey={process.env.OPENAI_API_KEY!} /> */}
    </>
  );
}
