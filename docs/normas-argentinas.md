# Normas argentinas

Con `--norms ar`, Torreon cita junto a cada chequeo el punto de dos normas argentinas con el que se relaciona:

- **BCRA**: *Requisitos mínimos para la gestión y control de los riesgos de tecnología y seguridad de la información*,
  texto ordenado por la Comunicación "A" 8401, con vigencia desde el 06/02/2026.
  [Texto oficial](https://www.bcra.gob.ar/archivos/Pdfs/Texord/t-rmgcti.pdf).
- **DA 641/2021**: *Requisitos mínimos de seguridad de la información* para los organismos del Sector Público Nacional,
  Anexo I de la Decisión Administrativa 641/2021.
  [Texto oficial](https://argentina.gob.ar/normativa/351345_dea641_pdf/archivo).

Los dos textos se leyeron el 29/12/2026. **Ningún profesional legal o de auditoría revisó todavía estas relaciones.** El
reporte, el Markdown y el JSON muestran las dos cosas junto a las normas.

> **Que un chequeo se relacione con un punto no significa que se cumpla la norma.** Torreon ve lo que muestra un sitio
> público. Las normas piden además políticas, responsables, registros y controles internos que no se ven desde afuera.
> Esto no es asesoramiento legal ni una opinión de auditoría.

## Qué pide cada punto y por qué se relaciona

| Punto | Qué trata | Chequeos | Relación |
|---|---|---|---|
| BCRA 5.3, Normas y procedimientos | Entre los procedimientos que pide, está aplicar configuraciones seguras | HDR-001 a HDR-005, CKE-001, EML-001 a EML-003 | Los encabezados, las cookies y los registros de correo son parte de la configuración del servicio |
| BCRA 5.7.4, Controles sobre la información | Incluye cifrar la información en tránsito | TRN-001 a TRN-005 | El certificado, la versión de TLS, la redirección y HSTS deciden si la conexión se cifra |
| BCRA 5.8.2, Gestión de amenazas y vulnerabilidades | Incluye tener puntos de contacto para recibir avisos de vulnerabilidades | GOV-001, DSC-001 | `security.txt` publica ese contacto. Las versiones visibles facilitan buscar vulnerabilidades conocidas |
| DA 641/2021, Directriz 6 | Uso de criptografía, con certificados digitales en los sitios de Internet del organismo | TRN-001 a TRN-003 | Revisan el certificado, su vigencia y el protocolo |
| DA 641/2021, Directriz 8 | Seguridad operativa, que abarca la gestión de vulnerabilidades y sus reportes | GOV-001, DSC-001 | Igual que en el punto 5.8.2 del BCRA |
| DA 641/2021, Directriz 9 | Protección de la información que se transfiere, también hacia afuera del organismo | TRN-004, TRN-005, EML-001 a EML-003 | La redirección a HTTPS, HSTS, SPF y DMARC protegen información en tránsito y el correo |
| DA 641/2021, Directriz 10 | Seguridad de los sistemas que se compran o desarrollan, con atención a las aplicaciones web | HDR-001 a HDR-005, CKE-001 | Son protecciones de la aplicación web en el navegador |

## Decisiones discutibles

- **El correo en el BCRA.** El texto leído no nombra SPF ni DMARC. Se citan en el punto 5.3, como configuración segura, y
  no en uno más específico.
- **Las versiones visibles.** No son una vulnerabilidad. Se citan donde se trata la gestión de vulnerabilidades porque
  le muestran a cualquiera qué software está expuesto.

Si una referencia te parece equivocada o la norma cambió, [abrí un issue](https://github.com/DeezRespect/Torreon/issues)
con el punto y el texto. El mapa está en [`controls.py`](../src/torreon/controls.py). Si trabajás en riesgo, legales o
auditoría y querés revisarlo, también es bienvenido: tu nombre aparecería en el reporte solo si estás de acuerdo.
