const jwt = require('jsonwebtoken');
const crypto = require('crypto');
// signs session tokens with ECDSA P-256
exports.sign = (claims, key) => jwt.sign(claims, key, { algorithm: 'ES256' });
exports.newKey = () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
exports.sshType = 'ssh-ed25519';
