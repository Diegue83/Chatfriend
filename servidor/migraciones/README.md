# Base de datos de Chatfriends (Postgres en Neon + Flyway)

Desde v0.6.0 el servidor puede guardar todo en **Postgres de Neon**
(cuentas, historial cifrado, eventos y blobs multimedia), para que
los datos sobrevivan al disco efímero de Render. Sin `DATABASE_URL`
sigue funcionando con SQLite local como hasta v0.5.0 (útil para
desarrollar; en Render eso se borra en cada reinicio/redeploy).

## Arquitectura

```
App (Tauri) ──HTTPS/WSS──> Servidor (Render, Docker)
                              │  DATABASE_URL (secreto de runtime)
                              ▼
                           Neon Postgres ── tablas + archivos.datos (BYTEA)

GitHub Actions ──Flyway──> Neon Postgres
                 NEON_DATABASE_URL (secreto de migraciones, otro distinto)
```

- **Runtime**: el servidor lee `DATABASE_URL` de Render. Una sola
  conexión síncrona (crate `postgres` + TLS) tras el `Mutex`
  existente; si Neon la cierra por inactividad, reconecta y
  reintenta una vez fuera de transacción. Al arrancar reintenta con
  backoff por si Neon está despertando.
- **Esquema**: dos vías que deben coincidir.
  1. **Flyway** (esta carpeta): migraciones versionadas
     `V1__initial_schema.sql`, `V2__...`, aplicadas por GitHub
     Actions. Es la vía oficial para cambios de esquema.
  2. **Arranque del servidor** (`crear_esquema_postgres` en
     `servidor/src/db.rs`): crea el mismo esquema con
     `IF NOT EXISTS` + columnas aditivas como red de seguridad, para
     que un despliegue sin migraciones previas no se caiga. Si
     cambias una tabla, toca **ambos** sitios y añade migración
     nueva; nunca edites una migración ya aplicada.
- **Blobs**: con Postgres, el archivo cifrado vive en
  `archivos.datos` (BYTEA) y la foto de perfil en
  `usuarios.foto_perfil` (BYTEA). Con SQLite, los blobs van a disco
  (`UPLOADS_DIR`) y `datos` queda NULL.
- **Fallback SQLite**: sin `DATABASE_URL`, todo como antes
  (`DATABASE_PATH` + `UPLOADS_DIR`). La API y el cliente no cambian
  entre motores.

### Límite de almacenamiento de Neon

El plan gratuito de Neon limita el almacenamiento a **~0.5 GB** y
los blobs cuentan. Cada archivo puede pesar hasta 50 MB (límite del
servidor), así que unos pocos vídeos llenan la cuota. Los mensajes
efímeros ayudan: al vencer, la limpieza borra la fila de `archivos`
y con ella el BYTEA. Si el chat crece, el paso siguiente sería mover
los blobs a almacenamiento de objetos (R2/S3) y dejar en la BD solo
la referencia; hoy no hace falta.

## Relaciones entre tablas

```mermaid
erDiagram
    usuarios ||--o{ sesiones : "tiene"
    usuarios ||--o{ salas : "crea"
    salas ||--o{ sala_miembros : "miembros"
    usuarios ||--o{ sala_miembros : "pertenece"
    usuarios ||--o{ invitaciones_registro : "crea / usa"
    usuarios ||--o{ amistades : "solicitante"
    usuarios ||--o{ amistades : "destinatario"
    usuarios ||--o{ archivos : "autor"
    salas ||--o{ archivos : "adjunto en grupo"
    usuarios ||--o{ mensajes : "autor"
    salas ||--o{ mensajes : "en grupo"
    archivos ||--o{ mensajes : "adjunto"
    mensajes ||--o{ copias_mensaje : "copia por destinatario"
    usuarios ||--o{ copias_mensaje : "destinatario"
    usuarios ||--o{ permisos_descarga : "interruptor propio"
    usuarios ||--o{ eventos : "crea"
    salas ||--o{ eventos : "en grupo"
    eventos ||--o{ copias_evento : "copia por destinatario"
    usuarios ||--o{ copias_evento : "destinatario"
```

Los DM no tienen tabla propia: un mensaje/evento/archivo de DM lleva
`sala_id = NULL` y `dm_para = <otro usuario>`; en grupo lleva
`sala_id` y `dm_para = NULL`. Nunca ambos.

## Tablas

| Tabla | Qué guarda |
| --- | --- |
| `usuarios` | Cuenta: nombre único, `clave_hash` (argon2, nunca la contraseña), `codigo_publico` CF-XXXXXX único, `estado` (pendiente/aprobado/rechazado/desactivado), `es_admin`, `clave_publica` (JWK opaco), `foto_perfil` BYTEA (sin cifrar E2EE, solo se sirve a uno mismo y amigos aceptados). |
| `sesiones` | Tokens Bearer <redacted> su usuario. Se borran al desactivar/rechazar. |
| `salas` / `sala_miembros` | Grupos y su membresía. |
| `invitaciones_registro` | Códigos de un solo uso que crea el admin. |
| `amistades` | Solicitudes/relaciones (`pendiente`/`aceptada`), una fila por pareja. Solo amigos aceptados pueden DM/llamarse/verse en línea. |
| `archivos` | Metadatos del blob cifrado + `datos` BYTEA (con Postgres). El servidor no conoce nombre/mime/clave: viajan dentro del plaintext cifrado de cada copia. |
| `mensajes` | Metadatos: conversación (sala o DM), autor, tipo, archivo adjunto, `expira_en` si es efímero. Sin texto plano. |
| `copias_mensaje` | Una fila por destinatario con su `iv` + `ciphertext`, y `entregado_en`/`leido_en` para el estado agregado del autor. |
| `permisos_descarga` | Interruptor de descarga fuera de la app por propietario y conversación (`dm:<min>:<max>` / `sala:<id>`); solo se permite si todos lo tienen activo. |
| `eventos` / `copias_evento` | Igual que mensajes: metadatos (`fecha_hora` para el recordatorio, `avisado`) + copias cifradas por destinatario. |

No hay claves privadas en la BD ni mensajes descifrados en ningún
log: el servidor solo ve metadatos (quién, cuándo, tamaños) y
ciphertext. Todas las consultas del servidor son parametrizadas.

## Secretos: runtime vs migraciones

Son **dos secretos distintos** y no deben mezclarse:

| Secreto | Dónde vive | Para qué |
| --- | --- | --- |
| `DATABASE_URL` | Render → servicio → Environment | El servidor en runtime (leer/escribir datos). |
| `NEON_DATABASE_URL` | GitHub → Settings → Secrets and variables → Actions | Flyway en GitHub Actions (aplicar migraciones). |
| `NEON_DB_USER` / `NEON_DB_PASSWORD` | GitHub Actions (opcionales) | Solo si el usuario de migraciones difiere del de la URL. |

**Separación de usuarios (recomendada cuando sea viable en Neon):**
idealmente el usuario de **migraciones** puede crear/alterar tablas
y el usuario de **app** (runtime) solo puede
`SELECT/INSERT/UPDATE/DELETE` sobre las tablas, sin DDL. En el plan
gratuito de Neon el rol que crea el proyecto suele ser propietario
de todo; si creas un segundo rol para la app, dale solo DML y pon
su connection string en Render, dejando la del propietario solo en
GitHub Actions. Ojo: el servidor crea el esquema al arrancar como
red de seguridad; con un usuario de app sin DDL eso fallaría contra
una BD vacía, así que en ese caso aplica primero las migraciones
con Flyway y el arranque solo encontrará el esquema ya creado
(los `CREATE TABLE IF NOT EXISTS` seguirían necesitando permiso de
DDL en Postgres aunque la tabla exista... en la práctica, si vas a
separar usuarios, prueba el arranque contra una branch de Neon
antes de hacerlo en producción).

Ningún secreto va en el repo, en logs ni en resúmenes del workflow.
El workflow enmascara la contraseña y pasa a Flyway una URL JDBC
sin ella; exige TLS (`sslmode=require`, y falla si viene
`sslmode=disable`).

## Poner Neon en marcha (pasos para Diego)

1. Entra en [neon.tech](https://neon.tech), crea cuenta y un
   proyecto nuevo (elige la región más cercana; el plan gratuito
   basta para empezar, con su límite de ~0.5 GB).
2. En el panel del proyecto, copia la **connection string**
   (`postgres://usuario:contraseña@host/basededatos?sslmode=require`).
   Si la que copias trae `channel_binding=require`, no pasa nada:
   el servidor y el workflow lo retiran al conectar.
3. **Runtime**: en Render → tu servicio → **Environment**, añade
   `DATABASE_URL` con esa connection string y redespliega. En el
   log de arranque debe salir
   `base de datos: Postgres (DATABASE_URL); blobs en archivos.datos`.
   El admin de `ADMIN_USUARIO`/`ADMIN_CLAVE` se siembra igual que
   antes, ahora sobre Postgres.
4. **Migraciones**: en GitHub → repo → **Settings → Secrets and
   variables → Actions**, crea el secreto `NEON_DATABASE_URL` con
   la misma connection string (o la del usuario de migraciones si
   separas usuarios). Después lanza el workflow **Migraciones de
   base de datos (Flyway + Neon)** a mano desde la pestaña Actions
   para aplicar `V1` y comprobar que `validate + migrate + info`
   termina en verde.
5. Comprueba en la app: registra/entra, manda un mensaje y un
   archivo, redespliega el servidor en Render y verifica que todo
   sigue ahí (antes, con SQLite efímero, se perdía).

Sin `DATABASE_URL` en Render, el servidor sigue con SQLite efímero:
nada se rompe, pero nada persiste.

## Ejecutar migraciones

- **Automático**: push a `main` que toque `servidor/migraciones/**`
  (o el propio workflow) lanza Flyway `validate + migrate + info`.
- **Manual**: GitHub → Actions → *Migraciones de base de datos
  (Flyway + Neon)* → **Run workflow**.
- **Local** (opcional, con Docker y tu connection string en una
  variable de tu terminal, nunca en un archivo del repo):

  ```sh
  docker run --rm -v "$PWD/servidor/migraciones:/flyway/sql:ro" \
    -e FLYWAY_URL="jdbc:postgresql://HOST/BASE?sslmode=require" \
    -e FLYWAY_USER -e FLYWAY_PASSWORD \
    flyway/flyway:11 -locations=filesystem:/flyway/sql validate migrate info
  ```

Flyway guarda su historial en la tabla `flyway_schema_history` de
la propia BD. `validate` detecta si una migración ya aplicada fue
editada (checksum distinto) y falla antes de tocar nada.

## Añadir una migración nueva

1. Crea `V<N>__descripcion_corta.sql` con el siguiente número libre
   (p. ej. `V2__indice_mensajes_autor.sql`). Cambios **aditivos**:
   `CREATE TABLE/INDEX IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`.
   Nunca `DROP TABLE`/`TRUNCATE` (el workflow lo rechaza) ni editar
   migraciones ya aplicadas.
2. Refleja el mismo cambio en `crear_esquema_postgres`
   (`servidor/src/db.rs`) y, si aplica, en el esquema SQLite, para
   que el fallback siga funcionando.
3. Pruébala antes contra una **branch de Neon** (copia barata de la
   BD) lanzando el workflow con el secreto apuntando a la branch,
   o en local con Docker como arriba.
4. Mergea a `main`: el workflow la aplica. El despliegue del
   servidor en Render es aparte y solo cuando tú lo autorices.

## Restauración (Neon PITR / branches)

- **Branch**: en el panel de Neon puedes crear una branch desde un
  instante pasado (point-in-time restore según la retención de tu
  plan). Sirve para inspeccionar/recuperar datos sin tocar la
  principal: apunta un entorno de prueba a la branch, verifica, y
  solo entonces decide.
- **Restaurar producción**: crea la branch en el instante bueno,
  comprueba que los datos están, y cambia `DATABASE_URL` en Render
  (y `NEON_DATABASE_URL` en GitHub) a la branch restaurada, o usa
  la restauración del propio panel de Neon sobre la rama principal
  si tu plan lo permite. Hazlo con el servidor detenido o en
  mantenimiento para no escribir en dos sitios a la vez.
- Recuerda el E2EE: restaurar la BD recupera ciphertext y blobs,
  pero las claves privadas viven en los dispositivos; sin ellas el
  historial restaurado no se puede descifrar en un dispositivo nuevo.

## Verificación sin exponer credenciales

- Log de arranque en Render: línea `base de datos: Postgres...`
  (no imprime la URL).
- Workflow de migraciones: `info` lista versiones/estados de
  migraciones, sin host, usuario ni contraseña; el resumen tampoco
  lleva datos sensibles.
- En Neon, el panel muestra tamaño usado (vigila el límite de
  ~0.5 GB) y conexiones, sin necesidad de abrir la BD.
- Nunca pegues la connection string en issues, logs ni capturas: es
  la llave completa de la BD.

## Seguridad y privacidad

- Contraseñas de usuario: solo hash argon2 (`usuarios.clave_hash`).
- Sin claves privadas en servidor ni BD; mensajes/eventos/archivos
  solo como ciphertext por destinatario.
- Consultas parametrizadas en toda la capa `db.rs` (placeholders
  `?N` traducidos a `$N` en Postgres).
- TLS obligatorio hacia Neon (`sslmode=require`).
- Secretos solo en Render (runtime) y GitHub Actions (migraciones),
  nunca en el repo.

## Política futura: borrar mensajes tras entrega (DESACTIVADA)

Diego pidió valorar eliminar los mensajes del servidor tras
confirmar la entrega, y expirar los no entregados. **No está
implementado.** Queda preparada la variable
`BORRAR_TRAS_ENTREGA=false` (defecto en `render.yaml`); aunque se
ponga a `true`, el servidor solo avisa por log y **no borra nada**
hasta que Diego apruebe el cambio.

Impacto si se activara algún día (a decidir antes de implementarlo):

- **Se rompe el historial actual**: hoy el servidor guarda las
  copias cifradas y un dispositivo puede recuperar la conversación
  al entrar. Borrando tras entrega, el historial pasaría a vivir
  solo en cada dispositivo: reinstalar la app o cambiar de teléfono
  perdería la conversación, y un destinatario que no abrió la app
  antes de la expiración de no entregados nunca recibiría el
  mensaje.
- Habría que definir: qué cuenta como "entregado" (¿todos los
  destinatarios o cada copia por separado?), cuánto se guarda un no
  entregado, qué pasa con archivos/eventos, y cómo se avisa en la
  app de que el historial ya no se recupera del servidor.
- La expiración de mensajes **efímeros** existente no cambia: sigue
  borrando al vencer `expira_en`, con o sin esta política.
