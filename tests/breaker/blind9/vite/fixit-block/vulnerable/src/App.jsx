import { useEffect, useState } from "react";
import { db } from "./utils/db.js";
import LoginBox from "./views/LoginBox.jsx";
import NewRequest from "./views/NewRequest.jsx";
import RequestList from "./views/RequestList.jsx";
import Profile from "./views/Profile.jsx";

export default function App() {
  const [user, setUser] = useState(null);
  const [me, setMe] = useState(null);

  useEffect(() => {
    const { data } = db.auth.onAuthStateChange((_e, session) => setUser(session?.user ?? null));
    return () => data.subscription.unsubscribe();
  }, []);

  useEffect(() => {
    if (!user) return;
    db.from("residents")
      .select("*")
      .eq("id", user.id)
      .single()
      .then(({ data }) => setMe(data));
  }, [user]);

  if (!user) return <LoginBox />;

  return (
    <>
      {me && <Profile me={me} />}
      <NewRequest />
      <RequestList staff={me?.role === "caretaker" || me?.role === "manager"} />
    </>
  );
}
