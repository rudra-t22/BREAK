import { ChatBox } from './chat-box';

export default function Page() {
  return <ChatBox apiKey={process.env.OPENAI_API_KEY!} />;
}
