# Reporte de postura de seguridad

*Generado el 2026-12-29 16:10 UTC por Torreon 1.1.1 para ACME (datos de ejemplo)*

**Hoy alguien podría enviar correos en nombre de 3 de 4 dominios.**

| Dominio | Nota | Puntaje | Crítica | Alta | Media | Baja |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| portal.acme.example | **A** | 100 | 0 | 0 | 0 | 0 |
| shop.acme.example | **D** | 68 | 0 | 0 | 4 | 6 |
| legacy.acme.example | **F** | 0 | 0 | 5 | 4 | 7 |
| old.acme.example | **sin nota** |  | 0 | 0 | 2 | 0 |

La nota solo cubre 16 chequeos hechos desde afuera. Una A no significa que el sitio sea seguro, y esto no es una auditoría.

## Qué cambió desde el 2026-12-09

Desde el 2026-12-09: 4 corregidos, 1 mejoró, 1 nuevo, 1 empeoró, 14 sin verificar. En los 3 dominios con nota las dos veces, el promedio pasó de 51 a 56.

**Nuevo.** El chequeo corrió la vez anterior y esto no estaba.

- El certificado vence en menos de 30 días (shop.acme.example). Ahora: Vence el 2027-01-22 (faltan 24 días).

**Empeoró.** Ya estaba, con menos severidad.

- El certificado vence en menos de 14 días (legacy.acme.example). Antes: Vence el 2027-01-03 (faltan 25 días). Ahora: Vence el 2027-01-03 (faltan 5 días).

**Sin resultado anterior.** El dominio es nuevo en la lista, o la vez anterior no había con qué comparar.

- DMARC no tiene dirección para reportes (shop.acme.example). Ahora: No tiene la etiqueta rua=, así que no recibís reportes agregados.

**Sin verificar.** Estaba la vez anterior y ahora el chequeo no pudo correr, así que no cuenta como corregido.

- Negocia un protocolo obsoleto (TLSv1.1) (old.acme.example). Antes: Mejor protocolo ofrecido a un cliente moderno: TLSv1.1, cifrado ECDHE-RSA-AES128-SHA.
- HTTP no redirige a HTTPS (old.acme.example). Antes: http://old.acme.example/ respondió 200 sin redirigir.
- El certificado vence en menos de 30 días (old.acme.example). Antes: Vence el 2027-01-03 (faltan 25 días).
- Falta el encabezado HSTS (old.acme.example). Antes: La respuesta HTTPS no trae el encabezado Strict-Transport-Security.
- Falta la Content Security Policy (old.acme.example). Antes: No hay encabezado Content-Security-Policy.
- Otros sitios pueden incrustar este en un marco (old.acme.example). Antes: No hay X-Frame-Options ni frame-ancestors en la CSP.
- Cookies sin el atributo Secure (old.acme.example). Antes: Sin Secure: PHPSESSID.
- Cookies legibles desde JavaScript (old.acme.example). Antes: Sin HttpOnly: PHPSESSID.
- Cookies sin SameSite (old.acme.example). Antes: Sin SameSite: PHPSESSID.
- Falta X-Content-Type-Options (old.acme.example). Antes: El navegador puede adivinar el tipo de las respuestas.
- Referrer-Policy débil o ausente (old.acme.example). Antes: No hay encabezado Referrer-Policy.
- Falta Permissions-Policy (old.acme.example). Antes: La cámara, el micrófono, la ubicación y otras funciones no están restringidas.
- Los encabezados muestran versiones de software (old.acme.example). Antes: Server: Apache/2.4.29 (Ubuntu); x-powered-by: PHP/7.2.24.
- No hay security.txt (old.acme.example). Antes: /.well-known/security.txt respondió HTTP 404.

**Mejoró.** Sigue ahí, con menos severidad.

- DMARC solo observa (p=none) (shop.acme.example). Antes: No hay registro v=DMARC1 en \_dmarc.shop.acme.example. El dominio recibe correo (tiene MX). Ahora: v=DMARC1; p=none.

**Corregido.** El chequeo volvió a correr y ya no lo encuentra.

- Falta el encabezado HSTS (portal.acme.example). Antes: La respuesta HTTPS no trae el encabezado Strict-Transport-Security. Ahora: Strict-Transport-Security: max-age=63072000; includeSubDomains; preload.
- Otros sitios pueden incrustar este en un marco (portal.acme.example). Antes: No hay X-Frame-Options ni frame-ancestors en la CSP. Ahora: frame-ancestors 'self'.
- La CSP permite scripts en línea (portal.acme.example). Antes: script-src: 'self' 'unsafe-inline'. Ahora: default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'self'.
- Falta X-Content-Type-Options (shop.acme.example). Antes: El navegador puede adivinar el tipo de las respuestas. Ahora: El navegador no adivina el tipo de contenido.

## Qué podría hacer alguien hoy

- **Enviar correos que parecen tuyos** (shop.acme.example, legacy.acme.example, old.acme.example). Una factura o un pedido de contraseña con tu dirección como remitente puede llegar a la bandeja de entrada de alguien. Cada proveedor de correo aplica además sus propios filtros, así que no todos los mensajes llegan.
- **Leer o modificar una visita** (legacy.acme.example). Una visita que empieza sin cifrado se puede leer, modificar o desviar a otro sitio en el camino. El atacante tiene que estar en la misma red que la persona, por ejemplo un Wi-Fi abierto. Los navegadores que prueban HTTPS primero reducen el riesgo.
- **Tomar una sesión abierta** (shop.acme.example, legacy.acme.example). Quien consigue una cookie de sesión puede actuar como esa persona sin saber la contraseña. Importa si alguna de las cookies guarda una sesión. El camino por scripts necesita además una falla en el sitio, que Torreon no busca.
- **Esconder el sitio dentro de otra página** (shop.acme.example, legacy.acme.example). La persona cree que hace clic en una página y en realidad hace clic en la tuya. La persona tiene que abrir primero la página del atacante.
- **Buscar fallas conocidas de tu software** (legacy.acme.example). El sitio dice qué versión exacta usa, así que la lista de sus fallas públicas está a una búsqueda de distancia. Que la versión se vea no es una falla. Le ahorra un paso al atacante.

## Riesgos aceptados

- Falta Permissions-Policy en shop.acme.example, hasta el 2027-06-27. Responsable: Equipo web. Motivo: La tienda no usa cámara, micrófono ni ubicación.

## portal.acme.example: A (100/100)

No se encontraron problemas.

## shop.acme.example: D (68/100)

### [MEDIA] El certificado vence en menos de 30 días `TRN-002`

- **Evidencia:** Vence el 2027-01-22 (faltan 24 días).
- **Qué hacer:** Automatizar la renovación (ACME/certbot) y avisar al menos 30 días antes del vencimiento.
- **Controles:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10, BCRA 5.7.4, DA 641/2021 Directriz 6

### [MEDIA] Falta la Content Security Policy `HDR-001`

- **Evidencia:** No hay encabezado Content-Security-Policy.
- **Qué hacer:** Definir una CSP que empiece con "default-src 'self'" y ajustarla por página. Conviene probarla primero en modo report-only.
- **Controles:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1, BCRA 5.3, DA 641/2021 Directriz 10

### [MEDIA] Otros sitios pueden incrustar este en un marco `HDR-002`

- **Evidencia:** No hay X-Frame-Options ni frame-ancestors en la CSP.
- **Qué hacer:** Agregar "Content-Security-Policy: frame-ancestors 'self'" (o X-Frame-Options: SAMEORIGIN).
- **Controles:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1, BCRA 5.3, DA 641/2021 Directriz 10

### [MEDIA] DMARC solo observa (p=none) `EML-002`

- **Evidencia:** v=DMARC1; p=none
- **Qué hacer:** Pasar a p=quarantine y después a p=reject, una vez revisados los reportes agregados.
- **Controles:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5, BCRA 5.3, DA 641/2021 Directriz 9

### [BAJA] El max-age de HSTS es demasiado corto `TRN-005`

- **Evidencia:** Strict-Transport-Security: max-age=86400
- **Qué hacer:** Enviar 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.
- **Controles:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10, BCRA 5.7.4, DA 641/2021 Directriz 9

### [BAJA] Falta Permissions-Policy `HDR-005`

- **Evidencia:** La cámara, el micrófono, la ubicación y otras funciones no están restringidas.
- **Qué hacer:** Enviar, por ejemplo, 'Permissions-Policy: camera=(), microphone=(), geolocation=()'.
- **Controles:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1, BCRA 5.3, DA 641/2021 Directriz 10
- Aceptado por Equipo web hasta el 2027-06-27: La tienda no usa cámara, micrófono ni ubicación

### [BAJA] Cookies legibles desde JavaScript `CKE-001`

- **Evidencia:** Sin HttpOnly: cart
- **Qué hacer:** Agregar HttpOnly a las cookies de sesión y autenticación.
- **Controles:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1, BCRA 5.3, DA 641/2021 Directriz 10

### [BAJA] Cookies sin SameSite `CKE-001`

- **Evidencia:** Sin SameSite: cart
- **Qué hacer:** Usar SameSite=Lax (o Strict) para reducir la exposición a CSRF.
- **Controles:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1, BCRA 5.3, DA 641/2021 Directriz 10

### [BAJA] DMARC no tiene dirección para reportes `EML-002`

- **Evidencia:** No tiene la etiqueta rua=, así que no recibís reportes agregados.
- **Qué hacer:** Agregar rua=mailto:\<dirección\> para ver quién envía correo con tu dominio.
- **Controles:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5, BCRA 5.3, DA 641/2021 Directriz 9

### [BAJA] No hay security.txt `GOV-001`

- **Evidencia:** /.well-known/security.txt respondió HTTP 404.
- **Qué hacer:** Publicar /.well-known/security.txt con los campos Contact: y Expires: (RFC 9116).
- **Controles:** ISO 27001 A.6.8, NIST CSF 2.0 ID.RA-08, BCRA 5.8.2, DA 641/2021 Directriz 8


## legacy.acme.example: F (0/100)

### [ALTA] El certificado vence en menos de 14 días `TRN-002`

- **Evidencia:** Vence el 2027-01-03 (faltan 5 días).
- **Qué hacer:** Automatizar la renovación (ACME/certbot) y avisar al menos 30 días antes del vencimiento.
- **Controles:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10, BCRA 5.7.4, DA 641/2021 Directriz 6

### [ALTA] Negocia un protocolo obsoleto (TLSv1.1) `TRN-003`

- **Evidencia:** Mejor protocolo ofrecido a un cliente moderno: TLSv1.1, cifrado ECDHE-RSA-AES128-SHA.
- **Qué hacer:** Habilitar TLS 1.2 y 1.3 y deshabilitar TLS 1.0 y 1.1 (obsoletos según RFC 8996).
- **Controles:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10, BCRA 5.7.4, DA 641/2021 Directriz 6

### [ALTA] HTTP no redirige a HTTPS `TRN-004`

- **Evidencia:** http://legacy.acme.example/ respondió 200 sin redirigir.
- **Qué hacer:** Responder con una redirección 301 desde cada dirección HTTP a su equivalente HTTPS.
- **Controles:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10, BCRA 5.7.4, DA 641/2021 Directriz 9

### [ALTA] SPF permite cualquier remitente (+all) `EML-001`

- **Evidencia:** v=spf1 +all
- **Qué hacer:** Cambiar '+all' por '-all' (o '\~all' mientras se prueba).
- **Controles:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5, BCRA 5.3, DA 641/2021 Directriz 9

### [ALTA] No hay registro DMARC `EML-002`

- **Evidencia:** No hay registro v=DMARC1 en \_dmarc.legacy.acme.example. El dominio recibe correo (tiene MX).
- **Qué hacer:** Publicar 'v=DMARC1; p=quarantine; rua=mailto:dmarc@\<dominio\>' y pasar a p=reject cuando los reportes estén limpios.
- **Controles:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5, BCRA 5.3, DA 641/2021 Directriz 9

### [MEDIA] Falta el encabezado HSTS `TRN-005`

- **Evidencia:** La respuesta HTTPS no trae el encabezado Strict-Transport-Security.
- **Qué hacer:** Enviar 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.
- **Controles:** ISO 27001 A.8.24, ISO 27001 A.8.20, NIST CSF 2.0 PR.DS-02, CIS v8 3.10, BCRA 5.7.4, DA 641/2021 Directriz 9

### [MEDIA] Falta la Content Security Policy `HDR-001`

- **Evidencia:** No hay encabezado Content-Security-Policy.
- **Qué hacer:** Definir una CSP que empiece con "default-src 'self'" y ajustarla por página. Conviene probarla primero en modo report-only.
- **Controles:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1, BCRA 5.3, DA 641/2021 Directriz 10

### [MEDIA] Otros sitios pueden incrustar este en un marco `HDR-002`

- **Evidencia:** No hay X-Frame-Options ni frame-ancestors en la CSP.
- **Qué hacer:** Agregar "Content-Security-Policy: frame-ancestors 'self'" (o X-Frame-Options: SAMEORIGIN).
- **Controles:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1, BCRA 5.3, DA 641/2021 Directriz 10

### [MEDIA] Cookies sin el atributo Secure `CKE-001`

- **Evidencia:** Sin Secure: PHPSESSID
- **Qué hacer:** Marcar todas las cookies como Secure para que nunca viajen por HTTP sin cifrar.
- **Controles:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1, BCRA 5.3, DA 641/2021 Directriz 10

### [BAJA] Falta X-Content-Type-Options `HDR-003`

- **Evidencia:** El navegador puede adivinar el tipo de las respuestas.
- **Qué hacer:** Enviar 'X-Content-Type-Options: nosniff'.
- **Controles:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1, BCRA 5.3, DA 641/2021 Directriz 10

### [BAJA] Referrer-Policy débil o ausente `HDR-004`

- **Evidencia:** No hay encabezado Referrer-Policy.
- **Qué hacer:** Enviar 'Referrer-Policy: strict-origin-when-cross-origin'.
- **Controles:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1, BCRA 5.3, DA 641/2021 Directriz 10

### [BAJA] Falta Permissions-Policy `HDR-005`

- **Evidencia:** La cámara, el micrófono, la ubicación y otras funciones no están restringidas.
- **Qué hacer:** Enviar, por ejemplo, 'Permissions-Policy: camera=(), microphone=(), geolocation=()'.
- **Controles:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1, BCRA 5.3, DA 641/2021 Directriz 10

### [BAJA] Cookies legibles desde JavaScript `CKE-001`

- **Evidencia:** Sin HttpOnly: PHPSESSID
- **Qué hacer:** Agregar HttpOnly a las cookies de sesión y autenticación.
- **Controles:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1, BCRA 5.3, DA 641/2021 Directriz 10

### [BAJA] Cookies sin SameSite `CKE-001`

- **Evidencia:** Sin SameSite: PHPSESSID
- **Qué hacer:** Usar SameSite=Lax (o Strict) para reducir la exposición a CSRF.
- **Controles:** ISO 27001 A.8.9, ISO 27001 A.8.26, NIST CSF 2.0 PR.PS-01, CIS v8 4.1, BCRA 5.3, DA 641/2021 Directriz 10

### [BAJA] Los encabezados muestran versiones de software `DSC-001`

- **Evidencia:** Server: Apache/2.4.29 (Ubuntu); x-powered-by: PHP/7.2.24
- **Qué hacer:** Quitar las versiones de Server y X-Powered-By para que no se puedan cruzar con CVE conocidos.
- **Controles:** ISO 27001 A.8.9, ISO 27001 A.8.12, NIST CSF 2.0 PR.PS-01, BCRA 5.8.2, DA 641/2021 Directriz 8

### [BAJA] No hay security.txt `GOV-001`

- **Evidencia:** /.well-known/security.txt respondió HTTP 404.
- **Qué hacer:** Publicar /.well-known/security.txt con los campos Contact: y Expires: (RFC 9116).
- **Controles:** ISO 27001 A.6.8, NIST CSF 2.0 ID.RA-08, BCRA 5.8.2, DA 641/2021 Directriz 8


## old.acme.example: sin nota

El servidor web no respondió, así que la mayoría de los chequeos no pudo correr. Un puntaje solo reflejaría lo que falta.

### [MEDIA] No hay registro SPF `EML-001`

- **Evidencia:** No hay registro TXT v=spf1 en old.acme.example; cualquiera puede decir que envía correo desde ahí.
- **Qué hacer:** Publicar un registro TXT como 'v=spf1 include:\<tu-proveedor\> -all'.
- **Controles:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5, BCRA 5.3, DA 641/2021 Directriz 9

### [MEDIA] No hay registro DMARC `EML-002`

- **Evidencia:** No hay registro v=DMARC1 en \_dmarc.old.acme.example.
- **Qué hacer:** Publicar 'v=DMARC1; p=quarantine; rua=mailto:dmarc@\<dominio\>' y pasar a p=reject cuando los reportes estén limpios.
- **Controles:** ISO 27001 A.5.14, NIST CSF 2.0 PR.PS-01, CIS v8 9.5, BCRA 5.3, DA 641/2021 Directriz 9


**Fallaron 4 pedidos:** Falló la conexión TLS con old.acme.example:443: se agotó el tiempo de espera; Falló GET http://old.acme.example/: se agotó el tiempo de espera; Falló GET https://old.acme.example/: se agotó el tiempo de espera; Falló GET https://old.acme.example/.well-known/security.txt: se agotó el tiempo de espera

## Normas citadas

- **BCRA**: Requisitos mínimos para la gestión y control de los riesgos de tecnología y seguridad de la información, texto ordenado por Comunicación “A” 8401 (vigencia 06/02/2026)
- **DA 641/2021**: Requisitos mínimos de seguridad de la información para los organismos del Sector Público Nacional, Anexo I de la Decisión Administrativa 641/2021

Las normas argentinas se citan por el punto con el que se relaciona cada chequeo. Un chequeo aprobado no significa que se cumpla la norma. Las normas se leyeron el 2026-12-29 y ningún profesional legal o de auditoría revisó todavía esta relación.
