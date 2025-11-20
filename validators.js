import { body } from "express-validator";

export const validarCredenciales = [
  body("email")
    .trim() // elimina espacios al inicio y final
    .isEmail().withMessage("Email inválido.") // verifica formato email
    .normalizeEmail(), // normaliza email (minúsculas, etc.)
  body("password")
    .isString() // asegura que es string
    .isLength({ min: 6 }).withMessage("Mínimo 6 caracteres."),
  body("role")
    .optional() // si no viene el campo, no falla (se salta el resto de reglas). Si viene, sí valida.
    .isIn(["user","admin"]).withMessage("Rol inválido.") // debe ser 'user' o 'admin'
];

export const sanitizeBody = [
  body("*").escape() // escape básico anti-XSS para inputs tipo string
];
