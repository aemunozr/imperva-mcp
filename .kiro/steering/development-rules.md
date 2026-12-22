# Reglas de desarrollo

- No inventar endpoints, parámetros ni campos. Todo cliente cita su fuente en `docs/api_inventory.md`.
- Una API no pasa a VALIDATED por pruebas con mocks. Solo tras una prueba real autorizada.
- Campos no disponibles quedan en `null`. No se completan por suposición.
- Conservar los nombres originales de firmas y categorías de Imperva. Separar lo original de lo inferido por el MCP.
- Resultados parciales permitidos. Todo error se informa en `errors` y `coverage`.
- Lógica nueva no trivial lleva una prueba. Pruebas con fixtures sintéticos (IP de documentación 203.0.113.0/24, 198.51.100.0/24, 2001:db8::/32).
- Mantener `tasks.md` actualizado al cerrar cada fase.
- Minimizar tokens: `summary` por defecto, sin eventos completos salvo `include_raw_events` en `forensic`.
