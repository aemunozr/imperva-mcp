# Solución de problemas

| Síntoma | Causa probable | Acción |
|---|---|---|
| `coverage.waf = NOT_CONFIGURED` | `IMPERVA_WAF_ENABLED=false`, faltan credenciales o `site_ids` | Completar `.env` o variables. Ejecutar `scripts\validate_credentials.py` |
| `ACCESS_DENIED` | Clave sin permiso, o sitio fuera de la cuenta | Revisar el rol de la clave y el `site_id` |
| `RATE_LIMITED` | HTTP 429 | Bajar `MAX_REQUESTS_PER_MINUTE` o `MAX_CONCURRENT_REQUESTS` |
| `TIMEOUT` | Red lenta | Subir `IMPERVA_TIMEOUT_SECONDS` |
| `ERROR` con `res=...` | Imperva rechazó la consulta (parámetros) | Revisar el mensaje en `errors`. Puede indicar un cambio de contrato |
| `PARTIAL` con "truncados" | Más visitas que `max_events` | Subir `max_events` o acotar la ventana |
| `ACCESS_DENIED` (HTTP 403) con credenciales válidas | `IMPERVA_BASE_URL=https://api.imperva.com`. Ese host no atiende la API de Visitas (responde HTML de Incapsula) | Usar `https://my.imperva.com` o quitar la variable |
| Todo `NOT_SUPPORTED` salvo WAF | No hay API pública para ATO/ABP/Analytics | Ver `api_gaps.md` |
| Sin eventos y `SUCCESS/NO_DATA` | Sin visitas de esa IP en esos sitios y ventana | No es prueba de ausencia en otros sitios o módulos |
| `uv`: `UnknownIssuer` | Inspección TLS corporativa | `uv ... --system-certs`. No desactivar TLS |
| `curl` falla con `CRYPT_E_NO_REVOCATION_CHECK` | Revocación de certificados bloqueada por la red | Usar Python (`scripts\test_connection.py`) |
| El cliente MCP no ve herramientas | Ruta de Python incorrecta en `mcp.json` | Probar `scripts\smoke_test.py` |
