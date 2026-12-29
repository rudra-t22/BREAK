import type { GetServerSideProps } from "next";
import { prisma } from "../lib/server";

type Camera = { id: number; name: string; format: string; dayCents: number };

export default function Home({ cameras }: { cameras: Camera[] }) {
  return (
    <main>
      <h1>Rent a film camera</h1>
      {cameras.map((c) => (
        <article key={c.id}>
          <h2>{c.name}</h2>
          <p>{c.format}, {(c.dayCents / 100).toFixed(2)} a day</p>
        </article>
      ))}
    </main>
  );
}

export const getServerSideProps: GetServerSideProps = async () => ({
  props: { cameras: await prisma.camera.findMany({ orderBy: { name: "asc" } }) },
});
