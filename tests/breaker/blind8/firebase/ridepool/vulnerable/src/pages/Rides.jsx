import { useEffect, useState } from 'react';
import { collection, onSnapshot, orderBy, query } from 'firebase/firestore';
import { auth, callFunction, db } from '../firebase';

export default function Rides() {
  const [rides, setRides] = useState([]);

  useEffect(() => {
    const q = query(collection(db, 'rides'), orderBy('leavesAt'));
    return onSnapshot(q, (snap) => setRides(snap.docs.map((d) => ({ id: d.id, ...d.data() }))));
  }, []);

  return (
    <ul>
      {rides.map((ride) => (
        <li key={ride.id}>
          {ride.from} to {ride.to}, {ride.seatsLeft} seats left
          <button onClick={() => callFunction('bookSeats', { rideId: ride.id, seats: 1 })}>Take a seat</button>
          {ride.driverId === auth.currentUser?.uid && (
            <button onClick={() => callFunction('cancelRide', { rideId: ride.id })}>Cancel ride</button>
          )}
        </li>
      ))}
    </ul>
  );
}
