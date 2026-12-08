const express = require("express");
const { exec } = require("child_process");
const app = express();

app.get("/ping", (req, res) => {
  const host = req.query.host;
  exec("ping -c 1 " + host, (err) => {
    res.json({ ok: !err });
  });
});

app.listen(3000);
