# MIGA+ Manager — V1.0 · Integración inicial de solo lectura

La demostración en GitHub Pages permanece intacta. El panel conectado se sirve desde un Worker HTTPS separado, con acceso privado mediante una clave distinta de la de Mercado Libre.

## Despliegue guiado en Cloudflare Workers

1. Crear o ingresar a una cuenta personal en [Cloudflare](https://dash.cloudflare.com/). Mantener Workers Free y revisar los límites. La solución usa un Durable Object con almacenamiento SQLite.
2. Abrir **Workers & Pages → Create application → GitHub**. Autorizar acceso únicamente al repositorio BackBrights/miga-plus-manager.
3. Seleccionar la rama `main` para producción del Worker de prueba, con el directorio raíz `backend`. Nombre del Worker: `miga-plus-manager`. Comando de despliegue: `npx wrangler deploy`. Si se solicita comando de compilación, dejar vacío. El directorio backend contiene solo la integración de lectura y no modifica la demo.
4. Una vez desplegado, copiar el origen exacto del Worker (por ejemplo, `https://miga-plus-manager.<tu-subdominio>.workers.dev`, sin barra final). Si no hay un subdominio disponible, configurar workers.dev primero. En este momento el Worker mostrará "Configuración pendiente".
5. Ir a Settings → Variables and Secrets. Añadir **PUBLIC_ORIGIN** como variable de texto, y los siguientes tres valores como **Secret**, nunca como variables de compilación ni en GitHub:
   - MELI_CLIENT_SECRET: el Client Secret de MigaPlus Manager, copiado directamente desde Developers.
   - ADMIN_PASSWORD: una clave nueva y fuerte (mínimo 16 caracteres; distinta de la de MELI). Guardarla en un gestor de contraseñas.
   - TOKEN_KEY: una cadena aleatoria de al menos 32 caracteres, generada y guardada de forma privada. Puede usarse un generador de contraseñas de un gestor de contraseñas. No cambiarla sin desconectar primero el panel (o será imposible descifrar el registro).
   - Opcional: MELI_SELLER_ID como variable de texto, cuando conozcamos el ID numérico de la cuenta vendedora. Limita la vinculación a esa cuenta.
6. Confirmar que el navegador muestra el acceso privado en el origen del Worker. Sin los secretos completos, el servicio no permite iniciar sesión. No compartir claves, tokens, códigos OAuth ni capturas de la barra de direcciones.
7. En Mercado Libre Developers, conservar la Redirect URI original de GitHub Pages y **agregar** una adicional con el valor exacto `<origen del Worker>/oauth/callback`. Mantener Authorization Code, Refresh Token y PKCE. No es necesario utilizar Client Credentials. No configurar notificaciones por ahora. Validar si la edición solicita revisión; no iniciar OAuth hasta que MELI reconozca la nueva URI.
8. Ingresar al panel privado, seleccionar Autorizar en Mercado Libre e iniciar sesión en tu propia cuenta vendedora de Chile. Verificar el nombre de usuario, las publicaciones y los datos registrados. No es necesario reactivar las publicaciones para la consulta.
9. Validar las cifras contra MELI antes de implementar otras funciones (envíos pendientes, márgenes, sincronización de stock, publicidad). La V1.0 no ejecuta acciones sobre publicaciones, órdenes, precios o envíos.

## Alternativa por terminal (Node.js)

Desde el repositorio clonado: `git switch main`, `cd backend`, `npm install`, `npm test`, `npx wrangler login`, `npm run deploy`. Después usar el dashboard para el paso 5. La aplicación usa los endpoints de OAuth oficiales, PKCE S256 y el callback HTTPS del Worker.

## Alcance y seguridad

- Las credenciales de MELI no se guardan en código, GitHub Pages o el navegador.
- La sesión de 12 horas usa cookie Secure, HttpOnly, SameSite=Lax. El inicio de sesión tiene límite temporal de intentos, y los POST solo admiten el origen del panel.
- Los tokens se cifran en almacenamiento con AES-GCM, y se actualizan en forma serializada (el refresh token rota y es de un solo uso).
- En esta fase solo hay una sesión privada a la vez; un nuevo acceso invalida la anterior. Las llamadas de negocio son GET.
- Desconectar localmente borra los tokens del panel pero no revoca la autorización en MELI. Para revocarla, hacerlo también en la configuración de aplicaciones autorizadas de Mercado Libre.
- No se almacenan datos de los compradores ni se muestran en el panel. No activar logs que capturen query strings OAuth o cabeceras sensibles.
- La ventana inicial es de 30 días, con hasta 50 publicaciones y 50 órdenes pagadas; si el total de órdenes abarca más de una página, no inventa facturación ni unidades. Stock y unidades por orden corresponden a cada publicación, no a bolsas físicas. La facturación es bruta y no incluye conciliación de comisiones, impuestos ni logística. Las órdenes canceladas pueden quedar excluidas.
- No hay actualización automática, webhooks ni operaciones de escritura sobre ventas/publicaciones. No es un producto certificado ni está validado aún con credenciales reales.
- Las pruebas Node usan exclusivamente un servicio de Mercado Libre simulado. No se ha ejecutado el despliegue real en Cloudflare ni autorización de una cuenta.
- Antes de activar una operación real, revisar la cuenta de GitHub y Cloudflare (2FA, acceso exclusivo y protección de ramas). No usar la rama como producción sin verificación.

Referencias:
- [Autenticación de Mercado Libre](https://developers.mercadolibre.cl/autenticacion-y-autorizacion)
- [Ítems y búsquedas](https://developers.mercadolibre.cl/es_ar/api-docs-es/items-y-busquedas)
- [Órdenes](https://developers.mercadolibre.cl/es_ar/atributos-y-variaciones/gestiona-ventas)
- [Visitas](https://developers.mercadolibre.cl/es_ar/manejo-de-envios/recurso-de-visitas)
- [Cloudflare Workers Builds](https://developers.cloudflare.com/workers/ci-cd/builds/)
- [Configuración de secretos](https://developers.cloudflare.com/workers/configuration/secrets/)
- [Precios de Durable Objects](https://developers.cloudflare.com/durable-objects/platform/pricing/)
