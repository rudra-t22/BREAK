const { initializeApp } = require('firebase-admin/app');
const { setGlobalOptions } = require('firebase-functions/v2');

initializeApp();
setGlobalOptions({ maxInstances: 5 });

Object.assign(exports, require('./vouchers'), require('./questions'), require('./barkeeper'), require('./hostPin'));
