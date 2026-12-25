import DOMPurify from "isomorphic-dompurify";

type Member = { name: string; headline: string; about: string };

export function TeamMember({ member }: { member: Member }) {
  const about = DOMPurify.sanitize(member.about);
  return (
    <div>
      <h4>{member.name}</h4>
      <p>{member.headline}</p>
      <div dangerouslySetInnerHTML={{ __html: about }} />
    </div>
  );
}
