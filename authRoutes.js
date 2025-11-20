// routes/authRoutes.js
import express from "express";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import crypto from "crypto";
import db from "../db.js";
import { validationResult } from "express-validator";
import { validarCredenciales } from "../utils/validators.js";
import dotenv from "dotenv";

dotenv.config();
const router = express.Router();

const SECRET_KEY = process.env.SECRET_KEY?.trim() || "fallbackSecret";
const JWT_EXPIRES = process.env.JWT_EXPIRES || "2h";

// -------------------------------------
// Helpers: rate limit por email/IP
// -------------------------------------
const WINDOW_MS = Number(process.env.RATE_WINDOW_MS || 15 * 60 * 1000); // 15m
const MAX_ATTEMPTS = Number(process.env.RATE_MAX || 5);

function tooManyAttempts(email, ip, cb) {
  const since = new Date(Date.now() - WINDOW_MS).toISOString();
  db.get(
    `SELECT COUNT(*) AS c
     FROM login_attempts
     WHERE (email = ? OR ip = ?) AND created_at >= ?`,
    [email, ip, since],
    (err, row) => cb(err, row?.c >= MAX_ATTEMPTS)
  );
}

function recordAttempt(email, ip, ok) {
  db.run(
    `INSERT INTO login_attempts (email, ip, ok) VALUES (?,?,?)`,
    [email, ip, ok ? 1 : 0]
  );
}

// -------------------------------------
// 📝 REGISTRO
// -------------------------------------
router.post("/register", validarCredenciales, (req, res) => { //Middleware de validación
  const errors = validationResult(req); //Recupera los errores generados por las validaciones
  if (!errors.isEmpty()) //Indica si hubo errores o no
    return res.status(400).json({ error: errors.array()[0].msg }); //Devuelve el primer error

  const { email, password, role } = req.body;
  if (!email || !password) // Verifica que email y password estén presentes, el ! es para eso
    return res.status(400).json({ error: "⚠️ Email y contraseña requeridos." });

  const hashedPassword = bcrypt.hashSync(password, 10);
  const cleanRole = (role || "user").trim().toLowerCase(); // Por defecto 'user'

  db.run(
    `INSERT INTO users (email, password, role) VALUES (?,?,?)`,
    [email, hashedPassword, cleanRole],
    function (err) {
      if (err) {
        if (err.message.includes("UNIQUE")) {
          return res
            .status(400)
            .json({ error: "❌ Ese email ya está registrado." });
        }
        console.error("❌ Error al registrar:", err);
        return res.status(500).json({ error: "Error interno al registrar." });
      }
      console.log(`✅ Nuevo usuario: ${email} (${cleanRole})`);
      res.status(201).json({ message: "✅ Usuario registrado correctamente." });
    }
  );
});

// -------------------------------------
// 🔑 LOGIN (COOKIE con ID opaco) o (JWT)
// -------------------------------------
router.post("/login", (req, res) => {
  const { email, password, mode } = req.body;

  if (!email || !password) {
    return res.status(400).json({ error: "⚠️ Completá todos los campos." });
  }

  const ip =
    req.headers["x-forwarded-for"]?.split(",")[0]?.trim() ||
    req.socket.remoteAddress ||
    "";

  // ⏱ Rate limit
  tooManyAttempts(email, ip, (err, blocked) => {
    if (err) {
      return res.status(500).json({ error: "Error interno." });
    }

    if (blocked) {
      return res
        .status(429)
        .json({ error: "⏳ Demasiados intentos. Probá más tarde." });
    }

    // 🔍 Buscar usuario
    db.get(`SELECT * FROM users WHERE email = ?`, [email], (err2, user) => {
      if (err2) {
        console.error("❌ Error DB:", err2);
        return res.status(500).json({ error: "Error interno del servidor." });
      }

      if (!user) {
        recordAttempt(email, ip, false);
        return res.status(400).json({ error: "❌ Usuario no encontrado." });
      }

      const ok = bcrypt.compareSync(password, user.password);
      recordAttempt(email, ip, ok);

      if (!ok) {
        return res.status(401).json({ error: "🚫 Credenciales inválidas." });
      }

      // 🍪 MODO COOKIE
      if (mode === "cookie") {
        const sessionId = crypto.randomUUID();
        const expiresAt = new Date(Date.now() + 2 * 60 * 60 * 1000).toISOString();

        db.run(
          `INSERT INTO sessions (id, user_id, expires_at) VALUES (?,?,?)`,
          [sessionId, user.id, expiresAt],
          (e3) => {
            if (e3) {
              console.error("❌ Error creando sesión:", e3);
              return res.status(500).send("Error creando sesión.");
            }

            // ⚠️ Todo en la MISMA respuesta
            res.cookie("session_id", sessionId, {
              httpOnly: true,
              secure: process.env.NODE_ENV === "production",
              sameSite: "lax",
              maxAge: 2 * 60 * 60 * 1000,
              path: "/",
            });

            console.log(`🍪 Login con cookie → ${email} (${user.role})`);
            return res.redirect("/auth/perfil");
          }
        );

        // ⛔ IMPORTANTE: cortar acá el flujo de /login
        return;
      }

      // 🔐 MODO JWT (DEFAULT)
      const token = jwt.sign(
        { id: user.id, email: user.email, role: user.role },
        SECRET_KEY,
        { expiresIn: JWT_EXPIRES }
      );

      console.log(`🔐 Login con JWT → ${email} (${user.role})`);

      return res.render("jwtSession", {
        email: user.email,
        role: user.role,
        token,
      });
    });
  });
});


// -------------------------------------
// 👤 PERFIL (híbrido: Cookie o JWT)
// -------------------------------------
router.get("/perfil", (req, res) => {
  const authHeader = req.headers.authorization;

  // 1) JWT
  if (authHeader && authHeader.startsWith("Bearer ")) {
    const token = authHeader.slice(7);
    try {
      const user = jwt.verify(token, SECRET_KEY);
      return res.render("perfil", {
        user,
        mode: "jwt",
        csrfToken: req.csrfToken(),
      });
    } catch (err) {
      console.error("❌ Error JWT en /perfil:", err.message);
      return res.status(401).send("🚫 Token inválido o expirado.");
    }
  }

  // 2) Cookie (lookup en DB)
  const sid = req.cookies?.session_id;
  if (sid) {
    db.get(
      `SELECT s.id, s.expires_at, u.id as user_id, u.email, u.role
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.id = ?`,
      [sid],
      (e4, row) => {
        if (e4) {
          console.error("❌ Error DB sesión:", e4);
          return res.status(500).send("Error validando sesión.");
        }
        if (!row) return res.status(401).send("🚫 Sesión inválida o expirada.");
        if (Date.parse(row.expires_at) <= Date.now())
          return res.status(401).send("🚫 Sesión expirada.");

        const user = { id: row.user_id, email: row.email, role: row.role };
        return res.render("perfil", {
          user,
          mode: "cookie",
          csrfToken: req.csrfToken(),
        });
      }
    );
    return;
  }

  return res.status(401).send("🚫 Sesión no válida.");
});

// -------------------------------------
// 👑 PANEL ADMIN (híbrido: JWT o Cookie)
// -------------------------------------
router.get("/admin", (req, res) => {
  const authHeader = req.headers.authorization;

  // 1) JWT
  if (authHeader && authHeader.startsWith("Bearer ")) {
    const token = authHeader.slice(7);
    try {
      const user = jwt.verify(token, SECRET_KEY);
      if (user.role !== "admin")
        return res.status(403).send("🚫 Solo administradores pueden acceder.");
      return res.render("admin", { user, csrfToken: req.csrfToken() });
    } catch (err) {
      console.error("❌ Error JWT en /admin:", err.message);
      return res.status(401).send("🚫 Token inválido o expirado.");
    }
  }

  // 2) Cookie (lookup en DB)
  const sid = req.cookies?.session_id;
  if (sid) {
    db.get(
      `SELECT s.id, s.expires_at, u.id as user_id, u.email, u.role
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.id = ?`,
      [sid],
      (e5, row) => {
        if (e5) {
          console.error("❌ Error DB sesión:", e5);
          return res.status(500).send("Error validando sesión.");
        }
        if (!row) return res.status(401).send("🚫 Sesión inválida.");
        if (Date.parse(row.expires_at) <= Date.now())
          return res.status(401).send("🚫 Sesión expirada.");
        if (row.role !== "admin")
          return res.status(403).send("🚫 Solo administradores pueden acceder.");

        const user = { id: row.user_id, email: row.email, role: row.role };
        return res.render("admin", { user, csrfToken: req.csrfToken() });
      }
    );
    return;
  }

  return res.status(401).send("🚫 Token o sesión inválida.");
});

// -------------------------------------
// 🚪 LOGOUT
// -------------------------------------
router.post("/logout", (req, res) => {
  const sid = req.cookies?.session_id;

  if (sid) {
    db.run(`DELETE FROM sessions WHERE id = ?`, [sid], (err) => {
      if (err) console.error("Error al eliminar sesión:", err);
    });
  }

  res.clearCookie("session_id", { path: "/" });
  res.clearCookie("access_token", { path: "/" });
  res.status(200).json({ message: "✅ Sesión cerrada correctamente." });
});

// -------------------------------------
// ✅ CHECK SESSION (híbrido)
// -------------------------------------
router.get("/check-session", (req, res) => {
  // 1) Cookie (DB)
  const sid = req.cookies?.session_id;
  if (sid) {
    return db.get(
      `SELECT s.id, s.expires_at, u.id as user_id, u.email, u.role
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.id = ?`,
      [sid],
      (e6, row) => {
        if (e6) {
          console.error("❌ check-session DB error:", e6.message);
          return res.status(401).json({ active: false });
        }
        if (!row) return res.status(401).json({ active: false });
        if (Date.parse(row.expires_at) <= Date.now())
          return res.status(401).json({ active: false });

        return res
          .status(200)
          .json({ active: true, user: { id: row.user_id, email: row.email, role: row.role } });
      }
    );
  }

  // 2) JWT (header)
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith("Bearer ")) {
    try {
      const token = authHeader.slice(7);
      const user = jwt.verify(token, SECRET_KEY);
      return res.status(200).json({ active: true, user });
    } catch (err) {
      console.error("❌ check-session error:", err.message);
      return res.status(401).json({ active: false });
    }
  }

  return res.status(401).json({ active: false });
});

// Aliases de compatibilidad
router.get("/perfil-cookie", (req, res) => res.redirect(302, "/auth/perfil"));
router.get("/perfil-jwt", (req, res) => res.redirect(302, "/auth/perfil"));

export default router;
