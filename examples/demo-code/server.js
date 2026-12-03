// Código vulnerável DE PROPÓSITO, para demonstrar a análise de código. Não use.
const express = require("express");
const { exec } = require("child_process");
const app = express();

app.get("/run", (req, res) => {
  exec("ls " + req.query.dir, (err, out) => res.send(out));
});

app.get("/calc", (req, res) => {
  res.send(String(eval(req.query.expr)));
});

app.get("/go", (req, res) => {
  res.redirect(req.query.url);
});

app.listen(3000);
