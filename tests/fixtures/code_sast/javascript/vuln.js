// Intentionally vulnerable JS SAST fixture (#94). Never executed.
const child_process = require("child_process");
const crypto = require("crypto");
const ejs = require("ejs");
const errorhandler = require("errorhandler");
const fs = require("fs");
const https = require("https");
const serialize = require("node-serialize");

function sqlVuln(db, userId) {
  return db.query(`SELECT * FROM users WHERE id = ${userId}`);
}

function cmdVuln(host) {
  return child_process.exec("ping -c 1 " + host);
}

function sstiVuln(tpl) {
  return ejs.render(tpl, {});
}

function ssrfVuln(req) {
  const target = req.query.url;
  return fetch(target);
}

function deserVuln(raw) {
  return serialize.unserialize(raw);
}

function pathVuln(req) {
  const name = req.params.file;
  return fs.readFileSync("/srv/data/" + name, "utf8");
}

function weakCryptoVuln(data) {
  return crypto.createHash("md5").update(data).digest("hex");
}

function tlsVuln() {
  return new https.Agent({ rejectUnauthorized: false });
}

function debugVuln(app) {
  app.use(errorhandler());
}

module.exports = {
  sqlVuln,
  cmdVuln,
  sstiVuln,
  ssrfVuln,
  deserVuln,
  pathVuln,
  weakCryptoVuln,
  tlsVuln,
  debugVuln,
};
