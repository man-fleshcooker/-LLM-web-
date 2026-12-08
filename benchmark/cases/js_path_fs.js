const express = require("express");
const fs = require("fs");
const path = require("path");
const app = express();

app.get("/download", (req, res) => {
  const file = req.query.file;
  fs.readFile(path.join("/srv/files", file), (err, data) => {
    res.json({ ok: !err });
  });
});

app.listen(3000);
