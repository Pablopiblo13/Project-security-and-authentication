# SafeVault

SafeVault es una aplicación ASP.NET Core que combina las tres actividades de seguridad:

1. Validación de entrada y consultas SQLite parametrizadas.
2. Autenticación con BCrypt y autorización basada en roles (RBAC).
3. Depuración y pruebas contra SQL injection, XSS, credenciales inválidas y acceso RBAC.

## Ejecutar

```bash
dotnet restore
dotnet run --project Project/Project.csproj
```

Abra `http://localhost:5296/webform.html`.

## Pruebas

```bash
dotnet test Project.Tests/Project.Tests.csproj
```

## Endpoints

- `GET /health`: estado.
- `POST /submit`: valida username/email y guarda un usuario.
- `POST /register`: registra usuario con contraseña BCrypt.
- `POST /login`: devuelve token opaco para credenciales válidas.
- `GET /admin`: requiere token Bearer de usuario con rol `Admin`.

Para crear un administrador al iniciar, configure variables de entorno:

```bash
export SafeVault__SeedAdminUsername=root
export SafeVault__SeedAdminPassword='ContraseñaSegura!123'
```

No incluya contraseñas reales en `appsettings.json` ni en el repositorio.

## Vulnerabilidades identificadas y correcciones

- **SQL injection:** las consultas originales de ejemplo no tenían una implementación segura. SafeVault usa parámetros `@username`, `@email`, `@passwordHash` y `@role`; los valores nunca se concatenan en SQL.
- **XSS:** el formulario de ejemplo no escapaba contenido generado por usuario. SafeVault valida usernames con una lista blanca estricta, valida emails y proporciona `EncodeForHtml` para salida HTML.
- **Contraseñas débiles:** las contraseñas se almacenan con BCrypt, no en texto plano. La contraseña debe tener 12 caracteres y mayúscula, minúscula, dígito y símbolo.
- **Acceso no autorizado:** `/admin` exige un token válido y rol `Admin`; un usuario `User` recibe `403`.
- **Credenciales inválidas:** login devuelve `401` para usuario inexistente, contraseña incorrecta o usuario sin hash.

## Uso de Copilot

Microsoft Copilot ayudó a estructurar el proyecto, sugerir validaciones, identificar el riesgo de concatenación SQL, diseñar pruebas de ataque y revisar la separación entre autenticación y autorización. Las correcciones finales se verificaron con `dotnet build` y `dotnet test`.
