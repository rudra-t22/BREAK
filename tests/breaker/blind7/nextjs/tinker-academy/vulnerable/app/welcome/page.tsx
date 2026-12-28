"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";

function Welcome() {
  const courseId = useSearchParams().get("course");
  const [ready, setReady] = useState(false);

  useEffect(() => {
    fetch("/api/enroll", { method: "POST", body: JSON.stringify({ courseId }) }).then((r) => setReady(r.ok));
  }, [courseId]);

  return <h1>{ready ? "You are in! Open your course to begin." : "Finishing your enrollment..."}</h1>;
}

export default function WelcomePage() {
  return (
    <Suspense>
      <Welcome />
    </Suspense>
  );
}
