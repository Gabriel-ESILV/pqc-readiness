const crypto = require('crypto');
const ecdh = crypto.createECDH('prime256v1');
const key = crypto.randomBytes(16); // AES-128
const cipher = crypto.createCipheriv('aes-128-gcm', key, iv);
