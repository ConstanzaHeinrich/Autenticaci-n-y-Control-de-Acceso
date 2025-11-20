// app.js
import express from "express";
import helmet from "helmet";
import compression from "compression";
import cookieParser from "cookie-parser";
import path from "path";
import { fileURLToPath } from "url";
import csrf from "csurf";

import { loginLimiter } from "./config/security.js";
import authRoutes from "./routes/authRoutes.js";
import "./db.js"; // inicializa tablas

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();

// -------------------------------------
// Seguridad base
// -------------------------------------
app.use(
  helmet({
    // Para dev simplificado; en prod podés habilitar CSP con tus fuentes/scripts
    contentSecurityPolicy: false,
  })
);
app.use(compression());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// 🔒 No-cache para evitar volver a páginas tras logout
app.use((req, res, next) => {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("Expires", "0");
  next();
});

// -------------------------------------
// Vistas y estáticos
// -------------------------------------
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.use("/public", express.static(path.join(__dirname, "public")));

// -------------------------------------
// 🛡️ CSRF (solo para flujos con cookie)
// -------------------------------------
// Config basado en cookie httpOnly + sameSite estricto.
// secure en producción (HTTPS).
const csrfProtection = csrf({
  cookie: {
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.NODE_ENV === "production",
  },
});

// -------------------------------------
// Rate-limiter solo para login
// (se aplica antes de las rutas /auth)
// -------------------------------------
app.use("/auth/login", loginLimiter);

// -------------------------------------
// Rutas con CSRF (formularios bajo /auth)
// Inyectamos el token en res.locals para EJS.
// -------------------------------------
app.use(
  "/auth",
  csrfProtection,
  (req, res, next) => {
    // disponible como <%= csrfToken %> en las vistas renderizadas desde /auth
    res.locals.csrfToken = req.csrfToken();
    next();
  },
  authRoutes
);

// -------------------------------------
// Home (login/registro): también necesita token
// para renderizar formularios con <input _csrf>
// -------------------------------------
app.get("/", csrfProtection, (req, res) => {
  res.render("index", {
    csrfToken: req.csrfToken(),
  });
});

// -------------------------------------
// Health
// -------------------------------------
app.get("/health", (_req, res) => res.json({ ok: true }));

// -------------------------------------
// Manejo de errores CSRF
// -------------------------------------
app.use((err, req, res, next) => {
  if (err.code === "EBADCSRFTOKEN") {
    // Token inválido o ausente
    const wantsJson =
      req.headers.accept?.includes("application/json") || req.is("application/json");

    if (wantsJson) {
      return res.status(403).json({ error: "CSRF token inválido o ausente" });
    }
    return res.status(403).send("CSRF token inválido o ausente");
  }
  next(err);
});

export default app;
