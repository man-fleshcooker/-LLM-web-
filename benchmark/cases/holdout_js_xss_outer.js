const express = require("express");
const app = express();

app.post("/render", (req, res) => {
  const panel = document.getElementById("panel");
  panel.outerHTML = req.body.html;
  res.json({ ok: true });
});
