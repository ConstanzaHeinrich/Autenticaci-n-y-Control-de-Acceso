// middleware/auth.js
import jwt from "jsonwebtoken";
import dotenv from "dotenv";
import db from "../db.js";

dotenv.config();

const SECRET_KEY = process.env.SECRET_KEY?.trim() || "fallbackSecret";

// 🟢 Autenticación por Cookie (ID opaco en DB)
export function ensureCookieAuth(req, res, next) {   //valida sesiones basadas en una cookie session_id
  const sid = req.cookies?.session_id;
  if (!sid) return res.status(401).send("🚫 Sesión no válida.");

  db.get(
    `SELECT s.id, s.expires_at, u.id AS user_id, u.email, u.role
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.id = ?`,
    [sid],
    (err, row) => {
      if (err) {
        console.error("❌ Error DB sesión:", err);
        return res.status(500).send("Error validando sesión.");
      }
      if (!row) return res.status(401).send("🚫 Sesión no encontrada.");
      if (Date.parse(row.expires_at) <= Date.now()) {
        return res.status(401).send("🚫 Sesión expirada.");
      }
      req.user = { id: row.user_id, email: row.email, role: row.role, mode: "cookie" }; //Si es válida, carga los datos del usuario en req.user y deja pasar
      next();
    }
  );
}

// 🟣 Autenticación por JWT (Authorization: Bearer …)
export function ensureJWT(req, res, next) { //valida que venga un header Authorization: Bearer <token>, verifica el JWT con la SECRET_KEY
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer "))
    return res.status(401).send("🚫 Token no encontrado.");

  const token = authHeader.split(" ")[1];
  try {
    const decoded = jwt.verify(token, SECRET_KEY);
    req.user = decoded; //carga el contenido del token en req.user
    next();
  } catch (err) {
    console.error("❌ Error JWT:", err.message);
    return res.status(401).send("🚫 Token inválido o expirado.");
  }
}

// 🔒 Rol Admin
export function ensureAdmin(req, res, next) {
  if (req.user?.role !== "admin") {
    return res.status(403).send("🚫 Solo administradores pueden acceder.");
  }
  next();
}
