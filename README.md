# CollabCupido

Web de CollabCupido, agencia de influencers para marcas en Santiago: collabcupido.cl

- Página estática: `index.html` + `assets/`.
- Publicada con Cloudflare Pages (sin paso de build; carpeta de salida: la raíz).
- WhatsApp del formulario: +56 9 7434 5004. Correo: contacto@collabcupido.cl.
- Las fotos de `assets/img/` son provisorias (Wikimedia Commons, ver `credits.html`).

## Panel privado (collabcupido.cl/panel)
- Página: `panel/index.html`. API: `src/worker.js` (`/panel/api/*`), datos en un Durable Object (`PanelStore`).
- La clave NO está en el repositorio: es el secreto `PANEL_CLAVE` del Worker en Cloudflare (Configuración → Variables y secretos).
- Login con cookie firmada (30 días), máximo 8 intentos por IP cada 15 minutos.
