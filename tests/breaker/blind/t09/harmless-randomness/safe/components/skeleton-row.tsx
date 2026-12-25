export function SkeletonRow() {
  const width = `${40 + Math.floor(Math.random() * 50)}%`;
  return <div className="h-4 animate-pulse rounded bg-gray-200" style={{ width }} />;
}
