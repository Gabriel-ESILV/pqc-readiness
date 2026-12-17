const crypto = require('crypto');
const tls = require('tls');
// Hybrid key exchange first: protects today's traffic against "harvest now, decrypt later"
const context = tls.createSecureContext({ ecdhCurve: 'X25519MLKEM768:X25519', minVersion: 'TLSv1.3' });
const key = crypto.randomBytes(32);
const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
