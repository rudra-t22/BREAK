const features = [
  { title: "Fast", text: "Go live in <strong>five minutes</strong>." },
  { title: "Simple", text: "No setup. <em>Really.</em>" },
];

export function Features() {
  return (
    <ul>
      {features.map((feature) => (
        <li key={feature.title}>
          <h3>{feature.title}</h3>
          <p dangerouslySetInnerHTML={{ __html: feature.text }} />
        </li>
      ))}
    </ul>
  );
}
