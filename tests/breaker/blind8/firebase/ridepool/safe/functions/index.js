import { initializeApp } from 'firebase-admin/app';

initializeApp();

export { setupAccount, joinGroup } from './accounts.js';
export { bookSeats, cancelRide, rideCount } from './rides.js';
