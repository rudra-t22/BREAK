type Store = { name: string; accentColor: string; announcement: string };

const HEX_COLOR = /^#[0-9a-f]{6}$/i;

export function StoreTheme({ store }: { store: Store }) {
  const accent = HEX_COLOR.test(store.accentColor) ? store.accentColor : "#111827";
  return (
    <>
      <style dangerouslySetInnerHTML={{ __html: `:root { --accent: ${accent}; }` }} />
      <p className="announcement" style={{ color: store.accentColor }}>
        {store.announcement}
      </p>
    </>
  );
}
