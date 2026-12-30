# Iconos

No hay binarios en el repo a propósito. Genera el set completo (escritorio +
Android/iOS) desde un PNG cuadrado de al menos 1024×1024:

```bash
# desde app/
npm run tauri icon ruta/a/icono-1024.png
```

Eso crea en esta carpeta: `32x32.png`, `128x128.png`, `128x128@2x.png`,
`icon.icns`, `icon.ico` (los que referencia `tauri.conf.json`) y las variantes
móviles. Sin ellos, `tauri build` / `tauri android build` fallan al empaquetar.
