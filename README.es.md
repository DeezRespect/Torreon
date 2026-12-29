<div align="center">

<img src="docs/img/logo.svg" width="88" alt="">

# Torreon

**Mirá tus dominios como los ve alguien de afuera.**

[Sitio web](https://torreon.dev/es/) · [Reporte de ejemplo](https://torreon.dev/sample/es/report.html) · [English](README.md)

</div>

Torreon es una herramienta pasiva para evaluar la postura de seguridad de un sitio web. Mira lo que el sitio le muestra a
cualquiera (certificados, encabezados HTTP, cookies y registros de correo), encuentra las configuraciones de seguridad que
faltan o están mal, muestra qué podría hacer alguien con ellas y explica qué conviene arreglar primero.

Corre en tu computadora, en español o en inglés, sin cuenta y sin telemetría.

<img src="docs/img/es/report-summary.png" alt="Reporte de Torreon con datos de ejemplo: el veredicto, las brechas principales y el muro de chequeos por dominio">

*Las capturas usan datos de ejemplo. Los dominios `.example` son inventados.*

## Para quién es

Para desarrolladores que quieren revisar sus propios sitios, para equipos chicos sin especialista en seguridad y para
gente de riesgo o auditoría de IT que necesita evidencia vinculada a un control.

## Qué lo distingue

**Une los problemas.** Un encabezado que falta dice poco por sí solo. Torreon lee seis casos a partir de los resultados,
como tomar una sesión abierta o enviar correos que parecen tuyos, y calcula con cuántos arreglos alcanza para frenar cada
uno.

<img src="docs/img/es/report-case.png" alt="Un caso con datos de ejemplo: cinco problemas permiten tomar una sesión en un dominio y alcanza con arreglar dos">

**Podés probar los arreglos antes de hacerlos.** Marcás lo que pensás arreglar y ves cómo se cierra el muro, suben las notas
y se frenan los casos. [Probalo en la página](https://torreon.dev/es/#wall-h).

**Verifica que el arreglo funcionó.** Volvés a escanear y comparás: cada problema queda como corregido, mejorado, igual,
peor, nuevo o sin verificar, con la evidencia de los dos días lado a lado. Si un sitio no responde, nada cuenta como
corregido.

<img src="docs/img/es/report-changes.png" alt="Comparación con datos de ejemplo: cómo se movió el promedio en tres escaneos y qué es nuevo, qué empeoró, qué mejoró y qué se corrigió">

**Los riesgos se aceptan con nombre y fecha.** Un problema aceptado sigue en el muro y en el puntaje, sale de la lista de
arreglos y vuelve a contar cuando pasa la fecha.

**Cita normas argentinas.** Si lo pedís, cada chequeo muestra el punto de los requisitos del BCRA y de la Decisión
Administrativa 641/2021 con el que se relaciona. [Qué significa cada referencia](docs/normas-argentinas.md).

## Instalación

Necesitás Python 3.10 o más nuevo, y Git.

```bash
pip install git+https://github.com/DeezRespect/Torreon
```

## Uso

```bash
torreon serve --lang es                                    # en el navegador
torreon scan tudominio.com --lang es                       # en la terminal
torreon scan tudominio.com --lang es --html reporte.html   # guarda el reporte
torreon scan tudominio.com --lang es --norms ar            # cita las normas argentinas
torreon scan tudominio.com --accepted aceptados.toml       # con los riesgos aceptados
torreon scan tudominio.com --compare ultimo.json           # qué cambió desde ese reporte
torreon compare enero.json junio.json --lang es            # compara dos reportes guardados
torreon checks --lang es                                   # lista los chequeos
```

En Windows, si la terminal no reconoce `torreon`, escribí `python -m torreon` en su lugar.

Escaneá solo dominios propios o para los que tengas permiso.

Después de un escaneo en el navegador, **Volver a revisar y comparar** lo repite y muestra qué cambió, y **Probar los
arreglos** abre el simulador:

<img src="docs/img/es/app-repairs.png" alt="Simulador con datos de ejemplo: el promedio pasa de 56 a 91 y se frenan cuatro de cinco casos">

## Seguir un sitio en el tiempo

`--compare` recibe el reporte JSON de un escaneo anterior. No hay base de datos: cada JSON guarda también los números de los
escaneos previos. Si usás siempre el mismo archivo, el reporte muestra toda la evolución:

```bash
torreon scan tudominio.com --compare ultimo.json --json ultimo.json --html reporte.html
```

En CI, `--fail-on-new high` falla solo si un problema de severidad alta o crítica es nuevo, empeoró o no tiene un resultado
anterior. Hay un [ejemplo semanal para GitHub Actions](examples/github/weekly-scan.yml).

## Riesgos aceptados

Se guardan en un archivo. Cada entrada necesita responsable, motivo y fecha de vencimiento:

```toml
[[accepted]]
domain = "tienda.example.com"   # o "*" para todos los dominios
issue = "Falta Permissions-Policy"
reason = "La tienda no usa cámara, micrófono ni ubicación"
owner = "Equipo web"
expires = 2027-06-30
```

Mientras está vigente, `--fail-on` ignora ese problema. Torreon avisa cuando una entrada venció o ya no hace falta. En el
navegador, pegá el mismo texto en *Riesgos aceptados*.

## El reporte

El reporte HTML es un solo archivo, sin scripts ni pedidos externos. Se puede enviar por correo, archivar o imprimir en PDF.
**[Abrí el reporte de ejemplo](https://torreon.dev/sample/es/report.html)**.

## Qué revisa

Son 16 chequeos de seguridad de transporte, encabezados HTTP, cookies, exposición de información, autenticación de correo y
gobierno de seguridad. Cada problema trae la evidencia, por qué importa, qué hacer y los controles relacionados de
ISO/IEC 27001:2022, NIST CSF 2.0 y CIS Controls v8. Están todos en el [catálogo](docs/checks.md) (en inglés), o con
`torreon checks --lang es`.

## Límites

- **No es un test de penetración** ni lo reemplaza. No escanea puertos, no envía ataques y no intenta iniciar sesión.
- Ve la página principal y los registros DNS públicos, nada más.
- Una buena nota significa que estos 16 chequeos salieron bien. **No garantiza que el sitio sea seguro.**
- Que un chequeo se relacione con una norma no significa que la norma se cumpla. Ningún profesional legal o de auditoría
  revisó todavía esas relaciones.
- Los casos se deducen de los resultados. Cada uno dice qué más tiene que pasar para que ocurra.
- Una comparación mira dos momentos. No ve lo que pasó en el medio.
- Los resultados describen un momento puntual y hay que leerlos en contexto.
- Torreon no tuvo una auditoría de seguridad independiente.

La documentación completa está en el [README en inglés](README.md).

## Licencia

El código es [MIT](LICENSE) © 2026 Joaquín Hernández. Las tipografías incluidas usan la
[SIL Open Font License](src/torreon/ui/assets/fonts/).
