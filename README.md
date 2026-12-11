# SentinelAI Spring Boot API

Spring Boot REST API for login and authenticated dashboard requests. The API runs on port `8080` by default and targets Java 25.

## Start the API from Command Prompt

Open Command Prompt in this `backend` folder, select JDK 25, and run Maven:

```bat
set "JAVA_HOME=C:\Program Files\Java\jdk-25"
set "PATH=%JAVA_HOME%\bin;%PATH%"
mvn -version
mvn clean install
mvn spring-boot:run
```

Keep these commands in the same Command Prompt. Maven was defaulting to Java 11 on this machine; `mvn -version` should report Java 25 before you build. The `set` commands only change the current Command Prompt window.

Keep the API terminal running. In a second Command Prompt, start Angular from the parent project folder:

```bat
cd ..
npm start
```

Open `http://localhost:4200` and sign in with the local demo credentials **admin / admin**.

## Login API

`POST http://localhost:8080/api/auth/login`

```json
{"username":"admin","password":"admin"}
```

The response includes a short-lived HS256 bearer token, its expiration time, and the authenticated username and role. Send it as `Authorization: Bearer <token>` when calling protected API routes. `GET /api/auth/me` returns the authenticated user profile.

The Angular UI keeps the access token in `sessionStorage` for the current browser tab. Signing out clears the token in the browser; a copied stateless JWT remains valid until its one-hour expiry.

## Configure demo credentials and signing key

The built-in admin and signing key defaults are for local demonstration only. Set these variables in the API Command Prompt before starting the server to use private values:

```bat
set "APP_ADMIN_USERNAME=your-admin-name"
set "APP_ADMIN_PASSWORD=use-a-unique-strong-password"
set "APP_JWT_SECRET=your-base64-encoded-secret-of-at-least-32-bytes"
mvn spring-boot:run
```

The account is stored in memory and is not backed by a database. Set `APP_CORS_ALLOWED_ORIGIN_PATTERNS` if Angular uses another origin. For production, replace local origin patterns with exact trusted origins, and use a persistent identity store, HTTPS, managed secret storage, and a token revocation strategy suited to deployment.
