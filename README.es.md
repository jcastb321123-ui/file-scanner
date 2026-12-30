# FileScanner 0.2.0

[English and full technical reference](README.md)

**FileScanner es un ejemplo funcional de un núcleo compartido para analizar archivos.**
La primera aplicación localiza duplicados exactos, guarda un inventario en SQLite
y permite consultar los resultados aunque la carpeta original ya no esté disponible.

La idea es aprovechar el mismo recorrido de directorios, la identificación de
archivos físicos, la lectura por bloques y el registro de incidencias en herramientas
que resuelvan problemas distintos.

## Demostración en un minuto

Descarga el repositorio y extrae su contenido en una carpeta local. Necesitas
Python 3.11 o posterior con SQLite. La aplicación solo utiliza la biblioteca estándar.

Desde la carpeta del proyecto, en Windows ejecuta `python -B demo.py`.
En Linux utiliza `python3 -B demo.py`.

[La demostración](demo.py) crea cuatro archivos temporales. Dos contienen
`ABCD`, otro contiene `WXYZ` y el cuarto está vacío. El programa selecciona
candidatos por tamaño y huella SHA-256 y confirma la igualdad byte a byte.

```text
Files in the saved inventory: 4
Exact duplicate groups: 1
  notes-copy.txt = notes.txt
Redundant logical bytes: 4
```

El tercer archivo ocupa los mismos cuatro bytes que las dos copias, pero su
contenido difiere. El archivo vacío aparece en el inventario. Los cuatro bytes
redundantes indican el contenido repetido y no garantizan ese ahorro físico en disco.

La demostración cambia de ubicación su propia carpeta temporal antes de consultar
el resultado. Así se puede ver cómo el informe recupera la última observación
guardada sin volver a leer los originales. Al terminar se limpia el espacio temporal.

## Aplicaciones del núcleo

| Uso | Qué se puede aprovechar hoy | Qué habría que añadir |
|---|---|---|
| Detección de duplicados | Grupos confirmados por contenido y cálculo de redundancia | Reglas de conservación si se quiere gestionar las copias |
| Inventario de archivos | Rutas, tamaños, identidades físicas e incidencias | Clasificaciones específicas e informes a medida |
| Auditoría de copias de seguridad | Lectura, huellas y detección de problemas de acceso | Conservar una referencia fiable y contrastar los cambios posteriores |
| Comparación de carpetas antes de una migración | Inventariar cada árbol y comparar archivos seleccionados | Emparejar rutas relativas y distinguir altas, bajas y modificaciones |
| Organización de documentos | Metadatos, rutas y grupos de archivos idénticos | Reglas de clasificación, simulación de destinos y operaciones reversibles |

Las tres últimas aplicaciones son posibilidades de ampliación. El escáner actual
no borra, renombra, mueve ni sincroniza los archivos analizados.

## Uso con una carpeta local

Los comandos `scan`, `report` y `duplicates` devuelven datos en JSON. Guarda la
base en un directorio local privado, fuera del árbol analizado y de carpetas
sincronizadas. Los informes pueden revelar nombres, rutas y huellas.
Consulta los [comandos y sus opciones](README.md#quick-start) y las
[pruebas incluidas](tests/).

Esta es una versión de desarrollo. El soporte de Windows es experimental y la
validación completa en Linux está pendiente. Un resultado describe lo observado
durante el escaneo. Si el informe indica cobertura parcial, revisa las incidencias.
