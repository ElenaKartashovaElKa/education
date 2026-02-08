# Go REST auth (JWT demo)

Minimal REST API with registration, login, and a protected endpoint.

## Run

```bash
cd go-auth
AUTH_SECRET="change-me" go run .
```

## Endpoints

### Register

```bash
curl -X POST http://localhost:8080/api/register \
  -H "Content-Type: application/json" \
  -d '{"email":"user@example.com","password":"password123"}'
```

### Login

```bash
curl -X POST http://localhost:8080/api/login \
  -H "Content-Type: application/json" \
  -d '{"email":"user@example.com","password":"password123"}'
```

### Me (protected)

```bash
curl http://localhost:8080/api/me \
  -H "Authorization: Bearer <token>"
```
