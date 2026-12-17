// Session keys and login tokens for the shop's web app (example code for the scanner).
const crypto = require("crypto");
const jwt = require("jsonwebtoken");

const ecdh = crypto.createECDH("prime256v1");
ecdh.generateKeys();

const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });

function loginToken(userId) {
  return jwt.sign({ sub: userId }, privateKey, { algorithm: "RS256", expiresIn: "1h" });
}

module.exports = { ecdh, loginToken };
