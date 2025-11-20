import csurf from "csurf";
import { cookieFlags } from "../config/security.js";

const csrf = csurf({
  cookie: {
    httpOnly: true, //el navegador no permite leer la cookie desde JS → bloquea ataques XSS.
    secure: cookieFlags.secure, //solo se envía por HTTPS en producción.
    sameSite: cookieFlags.sameSite, //evita que la cookie se envíe en solicitudes cross-site → bloquea ataques CSRF.
    domain: cookieFlags.domain, //define el dominio para el cual la cookie es válida.
    path: cookieFlags.path //define la ruta para la cual la cookie es válida.
  },
  value: (req) => {
    return req.headers["csrf-token"] || req.body?._csrf || req.query?._csrf; //dónde buscar el token en la solicitud
  }
});

// Inyecta token para vistas / meta
export function csrfCookie(req, res, next) { // middleware para rutas que renderizan vistas con formularios
  csrf(req, res, () => {
    res.locals.csrfToken = req.csrfToken(); //disponible en vistas EJS como <%= csrfToken %>
    next();
  });
}

export function csrfErrorHandler(err, _req, res, next) { // manejo de errores CSRF, corta el paso a los ataques 
  if (err.code !== "EBADCSRFTOKEN") return next(err);
  return res.status(403).send("CSRF token inválido o ausente.");
}
