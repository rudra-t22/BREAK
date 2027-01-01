const HEX = /^#[0-9a-f]{6}$/i;
export function Theme({ shop }: { shop: { accent: string } }) {
  const accent = HEX.test(shop.accent) ? shop.accent : "#111827";
  return <style dangerouslySetInnerHTML={{ __html: `:root { --accent: ${accent}; }` }} />;
}
