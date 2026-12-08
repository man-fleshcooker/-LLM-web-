const express = require("express");
const app = express();

app.get("/user", async (req, res) => {
  const id = req.query.id;
  const sql = `SELECT * FROM users WHERE id = ${id}`;
  const rows = await db.query(sql);
  res.json(rows);
});

app.listen(3000);
