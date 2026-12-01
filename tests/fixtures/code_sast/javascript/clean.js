// Clean JS SAST fixture (#94): safe patterns must produce zero findings.
const child_process = require("child_process");
const crypto = require("crypto");
const ejs = require("ejs");
const fs = require("fs");
const https = require("https");
const path = require("path");

function sqlSafe(db, userId) {
  return db.query("SELECT * FROM users WHERE id = $1", [userId]);
}

function cmdSafe(host) {
  return child_process.execFile("ping", ["-c", "1", host]);
}

function sstiSafe() {
  return ejs.render("<h1>Hello</h1>", {});
}

function ssrfSafe(req) {
  return fetch("https://example.com/events", { method: "POST", body: JSON.stringify(req.body) });
}

function pathSafe(req, cb) {
  const safeName = path.basename(req.params.file);
  fs.writeFile("/srv/data/message.txt", req.body.message, cb);
  return fs.readFileSync("/srv/data/" + safeName, "utf8");
}

function cryptoSafe(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function tlsSafe() {
  return new https.Agent({ rejectUnauthorized: true });
}

module.exports = { sqlSafe, cmdSafe, sstiSafe, ssrfSafe, pathSafe, cryptoSafe, tlsSafe };
