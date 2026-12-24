# MIGA+ Manager

Demostración pública de una aplicación interna para gestionar una cuenta de vendedor de Mercado Libre Chile.

## Estado
**Demo estática.** No existe integración con la API, credenciales ni datos reales de compradores. Los indicadores, inventarios y pedidos que aparecen son ejemplos ficticios.

## Funcionalidades representadas
- Publicaciones de premezcla de pan de molde: 200 g ($7.990), pack x2 ($13.990) y pack x3 ($19.990).
- Editor simulado de precios que funciona exclusivamente en el navegador.
- Dashboard, inventario, órdenes, envíos, métricas y privacidad.
- Diseño adaptable a móviles.

## Publicación gratuita
GitHub → Settings → Pages → Build and deployment: Deploy from a branch → Branch: main, folder: / (root) → Save.

## Próximos pasos
La integración con la API de Mercado Libre requerirá autorización OAuth y un componente de servidor seguro. **Nunca** agregar tokens ni secretos a este repositorio público. La aprobación de Mercado Libre depende de su propia revisión.

El sitio está implementado en `index.html` sin dependencias ni pagos.
