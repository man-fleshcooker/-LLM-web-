const jwt = require("jsonwebtoken");
const token = jwt.sign({ sub: "user" }, secret, { algorithm: "none" });
