const express = require("express");
const app = express();

app.get("/proxy", async (req, res) => {
  const target = req.query.url;
  const response = await fetch(target);
  const text = await response.text();
  res.json({ length: text.length });
});

app.listen(3000);
