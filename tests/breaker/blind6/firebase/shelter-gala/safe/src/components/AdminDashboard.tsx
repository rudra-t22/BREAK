import { useEffect, useState } from "react";
import { collection, onSnapshot } from "firebase/firestore";
import { db } from "../firebase";

export default function AdminDashboard() {
  const [pledges, setPledges] = useState<any[]>([]);

  useEffect(
    () => onSnapshot(collection(db, "pledges"), (snap) => setPledges(snap.docs.map((d) => d.data()))),
    [],
  );

  return (
    <table>
      <tbody>
        {pledges.map((p, i) => (
          <tr key={i}>
            <td>{p.name}</td>
            <td>{p.email}</td>
            <td>{p.amount}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
