type Props = { searchParams: Promise<{ q?: string }> };

export default async function SearchPage({ searchParams }: Props) {
  const { q = "" } = await searchParams;
  return (
    <main>
      <h2>
        Results for <em>{q}</em>
      </h2>
    </main>
  );
}
