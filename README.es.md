<div align="center">

<img src="docs/img/logo.svg" width="88" alt="">

# Torreón

**Mirá tus dominios como los ve alguien de afuera.**

[Sitio web](https://deezrespect.github.io/torreon/) · [Reporte de ejemplo](https://deezrespect.github.io/torreon/sample/report.html) · [English](README.md)

</div>

Torreón es una herramienta pasiva para evaluar la postura de seguridad de un sitio web. Mira lo que el sitio le muestra a
cualquiera (certificados, encabezados HTTP, cookies y registros de correo), encuentra las configuraciones de seguridad que
faltan o están mal y explica qué conviene arreglar primero.

Corre en tu computadora, sin cuenta y sin telemetría. La interfaz y los reportes están en inglés.

<img src="docs/img/report-summary.png" alt="Reporte de Torreón con datos de ejemplo: el veredicto, las brechas principales y el muro de chequeos por dominio">

*Las capturas usan datos de ejemplo. Los dominios `.example` son inventados.*

## Para quién es

Para desarrolladores que quieren revisar sus propios sitios, para equipos chicos sin especialista en seguridad y para
gente de riesgo o auditoría de IT que necesita evidencia vinculada a un control.

## Instalación

Necesitás Python 3.10 o más nuevo, y Git.

```bash
pip install git+https://github.com/DeezRespect/torreon
```

## Uso

```bash
torreon scan tudominio.com                       # en la terminal
torreon serve                                    # en el navegador
torreon scan tudominio.com --html reporte.html   # guarda el reporte
torreon checks                                   # lista los chequeos
```

En Windows, si la terminal no reconoce `torreon`, escribí `python -m torreon` en su lugar.

Escaneá solo dominios propios o para los que tengas permiso.

<img src="docs/img/app-progress.png" alt="Un escaneo en curso con datos de ejemplo: cada dominio terminado aparece como una fila del muro">

## Qué revisa

Son 16 chequeos de seguridad de transporte, encabezados HTTP, cookies, exposición de información, autenticación de correo y
gobierno de seguridad. Cada problema trae la evidencia, por qué importa, qué hacer y los controles relacionados de
ISO/IEC 27001:2022, NIST CSF 2.0 y CIS Controls v8. Están todos en el [catálogo](docs/checks.md).

## Límites

- **No es un test de penetración** ni lo reemplaza. No escanea puertos, no envía ataques y no intenta iniciar sesión.
- Ve la página principal y los registros DNS públicos, nada más.
- Una buena nota significa que estos 16 chequeos salieron bien. **No garantiza que el sitio sea seguro.**
- Los resultados describen un momento puntual y hay que leerlos en contexto.
- Torreón no tuvo una auditoría de seguridad independiente.

La documentación completa está en el [README en inglés](README.md).

## Licencia

El código es [MIT](LICENSE) © 2026 Joaquín Hernández. Las tipografías incluidas usan la
[SIL Open Font License](src/torreon/ui/assets/fonts/).
