import dict from "@/messages/en.json";

export default function Home() {
  return <h1 className="text-5xl" dangerouslySetInnerHTML={{ __html: dict.hero.title }} />;
}
