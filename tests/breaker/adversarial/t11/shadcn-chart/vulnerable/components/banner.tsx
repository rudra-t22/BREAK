export function Banner({ user }: { user: { name: string } }) {
  return <div dangerouslySetInnerHTML={{ __html: `<b>Hi ${user.name}</b>` }} />;
}
