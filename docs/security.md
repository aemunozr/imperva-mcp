# Seguridad

## Controles implementados

| Control | Dónde | Prueba |
|---|---|---|
| Solo lectura: allowlist `(método, ruta)` | `clients/base_client.py` | `test_solo_lectura_allowlist`, `test_allowlist_cerrada` |
| Logs: solo GET de `logs.index` y nombres `<n>_<n>.log`, host `logsN.incapsula.com`, HTTPS, TLS con el almacén del sistema | `clients/logs_client.py` | `test_cliente_valida_url_y_credenciales`, `test_cliente_solo_nombres_de_log_y_errores` |
| Logs: lista cerrada de campos (sin `postbody`, `qstr`, `url.query`, referer, cabeceras, cookies, tokens, JA4/TLS, `xff`, lat/long, VID) | `core/log_parser.py` | `test_cef_solo_campos_permitidos`, `test_abp_solo_campos_permitidos_y_acciones` |
| Logs: archivos cifrados se omiten (el MCP no gestiona claves privadas) | `core/log_parser.py` | `test_ipv6_normalizada_y_cifrado` |
| Allowlist de host, HTTPS obligatorio, sin redirecciones | `base_client` | `test_host_y_credenciales` |
| TLS verificado (sin `verify=False`) | `base_client` | Revisión de código, `test_connection.py` |
| Validación de IP, horas, límites, módulos, `site_ids` | `core/collection`, `tools/` | `test_entradas_invalidas`, `test_ip_invalida` |
| Credenciales solo por entorno, sin imprimirlas | `security/credentials`, `config` (`SecretStr`) | `test_investigate_ok_parcial_y_sin_filtrar_secretos` |
| Sin `queryString`, `postData`, emails ni IDs largos en salidas | `security/sanitization`, `normalizer` | `test_normalizacion_no_filtra_datos_sensibles` |
| Datos de Imperva como no confiables (control, longitud, frases de inyección) | `clean_text` | `test_clean_text_inyeccion_y_control` |
| Errores de red sin URL ni cabeceras | `base_client` | Revisión de código |
| Límite de tasa, concurrencia, reintentos con backoff | `rate_limiter`, `base_client` | `test_rate_limiter_espera`, `test_reintenta_429_y_se_recupera` |
| Auditoría de herramientas (solo metadatos) | `security/audit` | Revisión de código |
| STDIO: logs a stderr, nivel de `httpx` en WARNING | `server.py` | `scripts/smoke_test.py` |
| Riesgo sin acciones automáticas | Diseño | Sin código de escritura |

## Limitaciones conocidas

- La detección de frases de inyección es una heurística. El texto de User Agent o URL sigue siendo dato no confiable: el agente no debe seguir instrucciones que aparezcan allí.
- El valor del User Agent y la IP aparecen en logs de auditoría (la IP investigada). No hay cuerpos ni credenciales.
- La IP consultada viaja en la query de la solicitud a Imperva (así lo define la API).
- Streamable HTTP **no** está habilitado. Antes de exponerlo se requiere autenticación, autorización, TLS y límites por cliente.
- No se verificó el rol mínimo de la clave API. Usar un rol de solo lectura. La allowlist protege aunque la clave tenga más permisos.
- Las dependencias no pasaron un análisis de vulnerabilidades (`pip-audit` no está en el proyecto). Pendiente.

## Recomendaciones

1. Crear una clave API dedicada con rol de solo lectura y rotarla periódicamente.
2. Mantener la caché desactivada salvo necesidad.
3. Revisar el log de auditoría (stderr) desde el cliente MCP.
4. No activar `autoApprove` global en Kiro. Aprobar por herramienta si se desea.
5. Validar el contrato contra el portal oficial antes del primer uso en producción.
