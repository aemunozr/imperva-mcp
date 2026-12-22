# Requisitos: imperva-security-mcp

## Introducción
Servidor MCP de solo lectura para investigar el comportamiento de direcciones IP con las API oficiales de Imperva. Lo usan analistas de un CSIRT bancario y, después, un SOC agéntico.

## Requisitos

### R1. Operación de solo lectura
Historia: como responsable de seguridad, quiero que el MCP no pueda cambiar la configuración de Imperva.
- R1.1 El cliente HTTP solo envía solicitudes cuyo `(método, ruta)` esté en una allowlist cerrada de consultas.
- R1.2 Una solicitud fuera de la allowlist produce un error antes de salir a la red.
- R1.3 Solo se permiten los hosts `my.imperva.com` y `api.imperva.com`, con TLS verificado.

### R2. Investigación consolidada de una IP
- R2.1 `investigate_ip` valida IPv4 e IPv6 y el rango temporal (máximo `IMPERVA_MAX_LOOKBACK_HOURS`).
- R2.2 Consulta los módulos habilitados en paralelo con concurrencia limitada y sin consultas duplicadas.
- R2.3 Devuelve resultados parciales. Cada fuente informa un estado (SUCCESS, NO_DATA, NOT_SUPPORTED, NOT_CONFIGURED, ACCESS_DENIED, RATE_LIMITED, TIMEOUT, ERROR, PARTIAL).
- R2.4 Un error de consulta no se interpreta como ausencia de actividad.
- R2.5 Un módulo sin API documentada responde `NOT_SUPPORTED` con la limitación.

### R3. Normalización
- R3.1 Todo evento se convierte a un esquema común (`schema_version` 1.0) con campos desconocidos en `null`.
- R3.2 Timestamps en UTC. Se conservan los valores originales de acción y firma.
- R3.3 Se eliminan `queryString`, `postData` y cualquier parámetro sensible de URLs.

### R4. Análisis determinista
- R4.1 Conteos, agrupaciones, first/last seen, ráfagas, recurrencia, multiaplicación y porcentajes de mitigación con denominador válido.
- R4.2 Sin LLM. Sin suma de eventos de módulos distintos como solicitudes únicas.
- R4.3 Una solicitud permitida no es evidencia de explotación.

### R5. Riesgo
- R5.1 Puntaje 0 a 100 configurable y explicable, niveles LOW, MEDIUM, HIGH, CRITICAL y UNKNOWN.
- R5.2 Riesgo y confianza son valores separados.
- R5.3 Sin evidencia suficiente, nivel UNKNOWN.
- R5.4 El resultado no dispara acciones automáticas.

### R6. Optimización para agentes
- R6.1 Niveles `summary` (defecto), `detailed`, `forensic`.
- R6.2 Límites de resultados y paginación.
- R6.3 Caché opcional con TTL, desactivada por defecto.

### R7. Seguridad de datos
- R7.1 Credenciales solo desde entorno. Nunca en logs ni respuestas.
- R7.2 Los datos de Imperva se sanitizan y se tratan como datos no confiables.
- R7.3 Auditoría de cada herramienta invocada sin registrar cuerpos.
- R7.4 STDIO: stdout solo para el protocolo, logs por stderr.

### R8. Honestidad sobre las API
- R8.1 Ninguna API se marca VALIDATED sin prueba real autorizada.
- R8.2 Sin endpoints inventados. Brechas documentadas en `docs/api_gaps.md`.

## Criterios de aceptación globales
Las 14 consultas de aceptación del encargo se responden con la información disponible o con una limitación explícita y documentada.
