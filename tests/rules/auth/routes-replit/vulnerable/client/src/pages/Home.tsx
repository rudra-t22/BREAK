export default function Home() {
  const { data } = useQuery({ queryKey: ["/api/documents"] });
  return <List items={data} />;
}
