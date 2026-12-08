const tls = require('tls');
tls.createServer({ maxVersion: 'TLSv1.2' });
tls.createServer({ ecdhCurve: 'x25519_kyber768' });
