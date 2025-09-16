import express from "express";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import fs from "fs";

const app = express();
app.use(express.json());

// Clave secreta para JWT
const SECRET_KEY = "clave_super_secreta";

// Archivos de "base de datos"
const usuariosFile = "./usuarios.json";
const mensajesFile = "./mensajes.json";

// Funciones auxiliares
const leerArchivo = (ruta) => JSON.parse(fs.readFileSync(ruta));
const escribirArchivo = (ruta, data) =>
  fs.writeFileSync(ruta, JSON.stringify(data, null, 2));

// =========================
// ENDPOINT LOGIN
// =========================
app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const usuarios = leerArchivo(usuariosFile);

  const usuario = usuarios.find((u) => u.username === username);
  if (!usuario) return res.status(400).json({ error: "Usuario no existe" });

  const validPassword = bcrypt.compareSync(password, usuario.password);
  if (!validPassword)
    return res.status(400).json({ error: "Contraseña incorrecta" });

  // Crear token
  const token = jwt.sign({ username }, SECRET_KEY, { expiresIn: "1h" });
  res.json({ message: "Login exitoso", token });
});

// Middleware para verificar token
function auth(req, res, next) {
  const header = req.headers["authorization"];
  if (!header) return res.status(401).json({ error: "Token requerido" });

  const token = header.split(" ")[1];
  try {
    req.user = jwt.verify(token, SECRET_KEY);
    next();
  } catch (err) {
    return res.status(403).json({ error: "Token inválido" });
  }
}

// =========================
// ENVIAR MENSAJE
// =========================
app.post("/mensajes", auth, (req, res) => {
  const { mensaje } = req.body;
  if (!mensaje) return res.status(400).json({ error: "Mensaje vacío" });

  const mensajes = leerArchivo(mensajesFile);
  const nuevoMensaje = {
    id: mensajes.length + 1,
    user: req.user.username,
    mensaje,
    fecha: new Date().toISOString(),
  };
  mensajes.push(nuevoMensaje);
  escribirArchivo(mensajesFile, mensajes);

  res.json({ message: "Mensaje enviado", data: nuevoMensaje });
});

// =========================
// RECIBIR MENSAJES
// =========================
app.get("/mensajes", auth, (req, res) => {
  const mensajes = leerArchivo(mensajesFile);
  res.json(mensajes);
});

// =========================
// INICIAR SERVIDOR
// =========================
const PORT = 3000;
app.listen(PORT, () => {
  console.log(`✅ Servidor corriendo en http://localhost:${PORT}`);
});
