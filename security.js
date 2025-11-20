import rateLimit from "express-rate-limit";

const PROD = process.env.NODE_ENV === "production";

export const loginLimiter = rateLimit({
  windowMs: Number(process.env.RATE_WINDOW_MS || 900000), // 15 min
  max: Number(process.env.RATE_MAX || 5),
  standardHeaders: true,
  legacyHeaders: false,
  message: "Demasiados intentos. Probá más tarde 🚫"
});

export const cookieFlags = {
  httpOnly: true,
  secure: PROD, // en prod true (HTTPS)
  sameSite: (process.env.COOKIE_SAMESITE || "lax"), //controla cuándo y desde dónde se envía tu cookie para evitar CSRF.
  domain: process.env.COOKIE_DOMAIN || "localhost", //le dice al navegador para qué dominio es válida la cookie.
  path: process.env.COOKIE_PATH || "/" //define en qué rutas del servidor la cookie es válida.
};
