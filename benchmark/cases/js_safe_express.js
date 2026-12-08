const express = require("express");
const app = express();

app.get("/user", async (req, res) => {
  const id = parseInt(req.query.id, 10);
  const rows = await db.query("SELECT * FROM users WHERE id = ?", [id]);
  res.json(rows);
});

app.listen(3000);
