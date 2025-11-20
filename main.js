(function () {
  "use strict";

  // -----------------------------
  // 🧩 Helpers
  // -----------------------------
  function getCsrf() { // obtiene el token CSRF desde el back-end 
    return document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") || "";
  }

  function getJwtMeta() { // obtiene el JWT desde el back-end 
    return document.querySelector('meta[name="jwt-token"]')?.getAttribute("content") || "";
  }

  // Header estándar que csurf reconoce (x-csrf-token / x-xsrf-token / csrf-token)
  function csrfHeader() {  //Crea el header correcto para que tu backend reconozca y valide el token CSRF.
    const token = getCsrf();
    return token ? { "X-CSRF-Token": token } : {};
  }

  // Helper para POST JSON con CSRF + cookies
  async function postJson(url, body) { //Función estándar para hacer POST con JSON + CSRF + cookies, sin repetir código.
    const res = await fetch(url, {
      method: "POST",
      credentials: "include", // manda/recibe cookies (modo cookie)
      headers: {
        "Content-Type": "application/json",
        ...csrfHeader(),
      },
      body: JSON.stringify(body || {}),
    });
    return res;
  }

  // -----------------------------
  // 🔗 Asignar eventos a botones
  // -----------------------------
  function attachEventHandlers() { //Conecta los botones del HTML con las funciones de lógica 
    const loginBtn = document.getElementById("loginBtn");
    if (loginBtn) loginBtn.onclick = login;

    const registerBtn = document.getElementById("registerBtn");
    if (registerBtn) registerBtn.onclick = register;

    const verPerfilBtn = document.getElementById("verPerfilBtn");
    if (verPerfilBtn) verPerfilBtn.onclick = verPerfil;

    const verAdminBtn = document.getElementById("verAdminBtn");
    if (verAdminBtn) verAdminBtn.onclick = verAdmin;

    const logoutBtn = document.getElementById("logoutBtn");
    if (logoutBtn) logoutBtn.onclick = logout;

    // ✅ nuevo: botón "Ir al inicio" de perfil
    const goHomeBtn = document.getElementById("goHomeBtn");
    if (goHomeBtn) goHomeBtn.onclick = () => (window.location.href = "/");
}


  // -----------------------------
  // 🔄 Reemplazo del HTML dinámico
  // -----------------------------

  //Reemplaza el contenido de la página con el HTML que devuelve el servidor
  // (sin recargar todo el sitio), actualiza tokens (CSRF/JWT) y vuelve a conectar los eventos.
  function replaceDocumentBodyFromHTML(htmlString) {
    try {
      const parser = new DOMParser();
      const doc = parser.parseFromString(htmlString, "text/html");
      document.body.innerHTML = doc.body.innerHTML;

      const newTitle = doc.querySelector("title")?.innerText;
      if (newTitle) document.title = newTitle;

      const newCsrf = doc.querySelector('meta[name="csrf-token"]')?.getAttribute("content");
      if (newCsrf) {
        let meta = document.querySelector('meta[name="csrf-token"]');
        if (!meta) {
          meta = document.createElement("meta");
          meta.setAttribute("name", "csrf-token");
          document.head.appendChild(meta);
        }
        meta.setAttribute("content", newCsrf);
      }

      const newJwt = doc.querySelector('meta[name="jwt-token"]')?.getAttribute("content");
      if (newJwt) {
        localStorage.setItem("token", newJwt);
        const metaJwt = document.querySelector('meta[name="jwt-token"]');
        if (metaJwt) metaJwt.remove();
      }

      attachEventHandlers();
    } catch (err) {
      console.error("Error al parsear HTML:", err);
      window.location.href = "/";
    }
  }

  // -----------------------------
  // 🔑 LOGIN
  // -----------------------------

  //Gestiona el login híbrido: si elegís cookies, hace form POST con _csrf; 
  // si elegís JWT, hace fetch JSON. Valida errores y recarga vistas o redirige según la respuesta.
  async function login() {
    const email = document.getElementById("email")?.value?.trim();
    const password = document.getElementById("password")?.value;
    const mode = document.querySelector("input[name='mode']:checked")?.value;
    const msgEl = document.getElementById("msg");

    if (!email || !password || !mode) {
      if (msgEl) msgEl.textContent = "⚠️ Completa email, password y modo.";
      return;
    }

    if (mode === "cookie") {
      // Para cookie-mode usamos form + _csrf oculto (válido con csurf)
      const csrf = getCsrf();
      const form = document.createElement("form");
      form.method = "POST";
      form.action = "/auth/login";
      form.style.display = "none";

      [["email", email], ["password", password], ["mode", "cookie"], ["_csrf", csrf]].forEach(([name, value]) => {
        const input = document.createElement("input");
        input.name = name;
        input.value = value;
        form.appendChild(input);
      });

      document.body.appendChild(form);
      form.submit();
      return;
    }

    // 🟣 LOGIN JWT (stateless)
    try {
      const res = await postJson("/auth/login", { email, password, mode: "jwt" });

      if (res.headers.get("content-type")?.includes("text/html")) {
        const html = await res.text();
        replaceDocumentBodyFromHTML(html);
        return;
      }

      if (!res.ok) {
        const text = await res.text();
        if (msgEl) msgEl.textContent = text || "Error al iniciar sesión.";
        return;
      }

      // si el server redirige a / o responde JSON ok:
      window.location.href = "/";
    } catch (err) {
      console.error("Error en login:", err);
      if (msgEl) msgEl.textContent = "Error de red al iniciar sesión.";
    }
  }

  // -----------------------------
  // 🧾 REGISTRO
  // -----------------------------
  async function register() {
    const email = document.getElementById("regEmail")?.value?.trim();
    const password = document.getElementById("regPassword")?.value;
    const role = document.getElementById("regRole")?.value || "user";
    const msg = document.getElementById("msg");

    if (!email || !password) {
      if (msg) msg.textContent = "⚠️ Completá todos los campos.";
      return;
    }

    try {
      const res = await postJson("/auth/register", { email, password, role });

      // puede venir JSON o redirección según tu backend
      if (res.ok) {
        // si es JSON:
        let data = null;
        const isJson = res.headers.get("content-type")?.includes("application/json");
        if (isJson) data = await res.json();

        alert("✅ Usuario registrado correctamente. Ahora podés iniciar sesión.");
        window.location.href = "/";
      } else {
        const data = await res.json().catch(() => ({}));
        if (msg) msg.textContent = data.error || "❌ Error al registrar.";
      }
    } catch (err) {
      console.error("Error en register:", err);
      if (msg) msg.textContent = "❌ Error de conexión.";
    }
  }

  // -----------------------------
  // 👤 PERFIL (JWT / COOKIE)
  // -----------------------------
  async function verPerfil() {
    const token = localStorage.getItem("token");
    try {
      const headers = { Accept: "text/html" };
      if (token) headers.Authorization = "Bearer " + token;

      const res = await fetch("/auth/perfil", { method: "GET", headers, credentials: "include" });

      if (res.ok) {
        const html = await res.text();
        replaceDocumentBodyFromHTML(html); // 🔥 esto reinyecta los handlers
      } else {
        alert("🚫 Sesión inválida o expirada. Volvé a iniciar sesión.");
        localStorage.removeItem("token");
        window.location.href = "/";
      }
    } catch (err) {
      console.error("Error al cargar perfil:", err);
      window.location.href = "/";
    }
  }

  // -----------------------------
  // 👑 ADMIN
  // -----------------------------
  async function verAdmin() {
    const token = localStorage.getItem("token");
    try {
      if (token) {
        const res = await fetch("/auth/admin", {
          method: "GET",
          headers: { Authorization: "Bearer " + token, Accept: "text/html" },
          credentials: "include",
        });

        if (res.ok) {
          const html = await res.text();
          replaceDocumentBodyFromHTML(html); // 👈 acá
        } else if (res.status === 403) {
          alert("🚫 Solo administradores pueden acceder.");
        } else {
          alert("❌ Token inválido o expirado. Volvé a iniciar sesión.");
          localStorage.removeItem("token");
          window.location.href = "/";
        }
      } else {
        // si no hay JWT, que el server decida (puede ser cookie-session)
        const res = await fetch("/auth/admin", {
          method: "GET",
          credentials: "include",
          headers: { Accept: "text/html" },
        });

        if (res.ok) {
          const html = await res.text();
          replaceDocumentBodyFromHTML(html); // 👈 y acá
        } else {
          window.location.href = "/";
        }
      }
    } catch (err) {
      console.error("Error al acceder a admin:", err);
      alert("Error al conectar con el servidor.");
    }
  }


  // -----------------------------
  // 🚪 LOGOUT
  // -----------------------------
  async function logout() {
    try {
      const res = await postJson("/auth/logout", {}); // incluye X-CSRF-Token + cookies
      if (!res.ok) {
        if (res.status === 403) {
          alert("⚠️ CSRF inválido o ausente. Refrescá la página e intentá de nuevo.");
        } else {
          alert("❌ No se pudo cerrar sesión correctamente.");
        }
      }
    } catch (err) {
      console.error("Error al cerrar sesión:", err);
      alert("❌ No se pudo cerrar sesión correctamente.");
    } finally {
      // limpiar clientes
      localStorage.removeItem("token");
      sessionStorage.clear();
      document.cookie = "session_id=; Max-Age=0; path=/;";
      // redirigir
      window.location.replace("/");
    }
  }

  // -----------------------------
  // 🕵️ CHECK SESSION (solo una vez)
  // -----------------------------
  async function checkSessionOnce() {
    try {
      const res = await fetch("/auth/check-session", { credentials: "include" });
      if (res.ok) {
        const data = await res.json();
        if (data.active && data.user) {
          const mailEl = document.getElementById("userMail");
          if (mailEl) mailEl.textContent = data.user.email;
        }
      }
    } catch (err) {
      console.error("Error verificando sesión:", err);
    }
  }

  // -----------------------------
  // ⚙️ Inicialización
  // -----------------------------
  window.login = login;
  window.register = register;
  window.verPerfil = verPerfil;
  window.verAdmin = verAdmin;
  window.logout = logout;

  document.addEventListener("DOMContentLoaded", () => {
    const jwtMeta = getJwtMeta();
    if (jwtMeta) {
      localStorage.setItem("token", jwtMeta);
      const meta = document.querySelector('meta[name="jwt-token"]');
      if (meta) meta.remove();
    }

    attachEventHandlers();
    checkSessionOnce();
  });

})();
