import { ChatBox } from './chat-box';

export default function Page() {
  return <ChatBox enabled={Boolean(process.env.OPENAI_API_KEY)} />;
}
