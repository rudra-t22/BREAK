type Props = { username: string; isPro: boolean };

export function UserBadge({ username, isPro }: Props) {
  const label = isPro ? `<strong>${username}</strong> PRO` : username;
  return <span className="badge" dangerouslySetInnerHTML={{ __html: label }} />;
}
