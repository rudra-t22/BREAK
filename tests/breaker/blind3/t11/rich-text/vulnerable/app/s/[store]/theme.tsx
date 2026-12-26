type Store = { name: string; accentColor: string; announcement: string };

export function StoreTheme({ store }: { store: Store }) {
  return (
    <>
      <style dangerouslySetInnerHTML={{ __html: `:root { --accent: ${store.accentColor}; }` }} />
      <p className="announcement">{store.announcement}</p>
    </>
  );
}
