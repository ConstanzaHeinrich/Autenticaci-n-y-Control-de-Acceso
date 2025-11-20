import sqlite3 from "sqlite3";
import path from "path";
import { fileURLToPath } from "url";
import bcrypt from "bcryptjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const dbPath = path.join(__dirname, "auth.db");
sqlite3.verbose();

// --------------------------------------------
// 📦 Conexión a la base de datos
// --------------------------------------------
const db = new sqlite3.Database(dbPath, (err) => {
  if (err) {
    console.error("❌ Error al conectar la base de datos:", err);
  } else {
    console.log("✅ Base de datos conectada correctamente");
    initializeTables();
  }
});

// --------------------------------------------
// 🧱 Creación de tablas necesarias
// --------------------------------------------
function initializeTables() {
  // 🧍 Tabla de usuarios
  db.run(
    `
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('user','admin')) DEFAULT 'user',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
    `,
    (err) => {
      if (err) console.error("❌ Error al crear tabla users:", err);
      else console.log("📋 Tabla 'users' lista ✅");
    }
  );

  // 🍪 Tabla de sesiones (para cookies)
  db.run(
    `
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      expires_at DATETIME NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    `,
    (err) => {
      if (err) console.error("❌ Error al crear tabla sessions:", err);
      else console.log("📋 Tabla 'sessions' lista ✅");
    }
  );

  // 🚫 Tabla de intentos fallidos de login (para bloqueo temporal)
  db.run(
    `
    CREATE TABLE IF NOT EXISTS login_attempts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT,
      ip TEXT,
      ok INTEGER DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
    `,
    (err) => {
      if (err) console.error("❌ Error al crear tabla login_attempts:", err);
      else console.log("📋 Tabla 'login_attempts' lista ✅");
    }
  );

  // 👑 Crear admin por defecto si no existe
  db.get("SELECT COUNT(*) as c FROM users WHERE role='admin'", (err, row) => {
    if (err) return console.error("❌ Error al verificar admin:", err);

    if (row?.c === 0) {
      const pass = bcrypt.hashSync("admin123", 10);
      db.run(
        "INSERT OR IGNORE INTO users (email, password, role) VALUES (?,?,?)",
        ["admin@example.com", pass, "admin"],
        (err) => {
          if (err) console.error("❌ Error al crear admin:", err);
          else console.log("👑 Usuario admin creado: admin@example.com / admin123");
        }
      );
    }
  });
}

// --------------------------------------------
// 📤 Exportación (modo ES Modules)
// --------------------------------------------
export default db;
