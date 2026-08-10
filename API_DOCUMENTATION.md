# NovaTrust Bank - API Documentation (JWT Authentication)

This documentation provides comprehensive details for the JWT-protected and training demonstration endpoints implemented in NovaTrust Bank.

---

## Overview

* **Base URL**: `http://localhost:3000/api`
* **Authentication Scheme**: `Bearer <JWT_TOKEN>` sent in the `Authorization` HTTP Header.
* **Token Format**: Signed JSON Web Token (JWT) using HMAC SHA-256 (`HS256`).

---

## Endpoints Summary

| Route | Method | Authentication Required | Description |
| :--- | :---: | :---: | :--- |
| `/api/login` | `POST` | **No** | Authenticates credentials and returns a signed JWT token. |
| `/api/user/profile` | `GET` | **Yes** | Returns authenticated user's profile details. |
| `/api/account-summary` | `GET` | **Yes** | Returns authenticated user's account balance and status. |
| `/api/transactions` | `GET` | **Yes** | Returns transaction history for the authenticated user. |
| `/api/transfer` | `POST` | **Yes** | Executes a funds transfer to another account. |
| `/api/beneficiaries` | `GET` | **Yes** | Returns saved beneficiaries for the user. |
| `/api/user/secure` | `GET` | **Yes** | Secure demonstration endpoint requiring valid JWT authentication. |
| `/api/user/vulnerable` | `GET` | **No** *(Training Only)* | Intentionally vulnerable endpoint returning sensitive user data without JWT validation. |

---

## Detailed Endpoint Specifications

### 1. User Login

* **Route**: `POST /api/login`
* **Authentication Required**: No

#### Request Example
```http
POST /api/login HTTP/1.1
Host: localhost:3000
Content-Type: application/json

{
  "username": "john",
  "password": "password123"
}
```

#### Response Example (200 OK)
```json
{
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "user": {
    "id": 2,
    "username": "john",
    "role": "customer"
  }
}
```

#### Security Notes
* Validates credentials against SQLite database.
* Generates a signed JWT with a 1-hour expiration time.
* Transmits user identity (`id`, `username`, `role`) within payload.

---

### 2. Secure User Profile

* **Route**: `GET /api/user/profile`
* **Authentication Required**: Yes (`Bearer <JWT>`)

#### Request Example
```http
GET /api/user/profile HTTP/1.1
Host: localhost:3000
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

#### Response Example (200 OK)
```json
{
  "success": true,
  "profile": {
    "id": 2,
    "username": "john",
    "email": "john.doe@novatrust.com",
    "fullname": "John Doe",
    "account_no": "1002938475",
    "balance": 12450.75
  }
}
```

#### Security Notes
* Protected by `jwtAuthMiddleware`.
* Missing or invalid token returns `401 Unauthorized`.

---

### 3. Account Summary

* **Route**: `GET /api/account-summary`
* **Authentication Required**: Yes (`Bearer <JWT>`)

#### Request Example
```http
GET /api/account-summary HTTP/1.1
Host: localhost:3000
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

#### Response Example (200 OK)
```json
{
  "success": true,
  "account": {
    "account_number": "1002938475",
    "account_type": "Savings & Checking",
    "currency": "USD",
    "balance": 12450.75,
    "account_holder": "John Doe",
    "email": "john.doe@novatrust.com",
    "status": "Active"
  }
}
```

---

### 4. Transactions List

* **Route**: `GET /api/transactions`
* **Authentication Required**: Yes (`Bearer <JWT>`)

#### Request Example
```http
GET /api/transactions HTTP/1.1
Host: localhost:3000
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

#### Response Example (200 OK)
```json
{
  "success": true,
  "count": 30,
  "transactions": [
    {
      "id": 30,
      "date": "2026-07-28 15:55",
      "description": "Home Depot Supplies",
      "type": "Debit",
      "amount": 135.5,
      "balance_after": 12450.75
    }
  ]
}
```

---

### 5. Funds Transfer

* **Route**: `POST /api/transfer`
* **Authentication Required**: Yes (`Bearer <JWT>`)

#### Request Example
```http
POST /api/transfer HTTP/1.1
Host: localhost:3000
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
Content-Type: application/json

{
  "recipient_account": "1002938481",
  "amount": 150.00,
  "description": "Payment for services"
}
```

#### Response Example (200 OK)
```json
{
  "success": true,
  "message": "Transfer processed successfully.",
  "transfer": {
    "sender_id": 2,
    "recipient_account": "1002938481",
    "amount": 150,
    "remaining_balance": 12300.75,
    "timestamp": "2026-08-04 11:45"
  }
}
```

---

### 6. Beneficiaries List

* **Route**: `GET /api/beneficiaries`
* **Authentication Required**: Yes (`Bearer <JWT>`)

#### Request Example
```http
GET /api/beneficiaries HTTP/1.1
Host: localhost:3000
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

#### Response Example (200 OK)
```json
{
  "success": true,
  "beneficiaries": [
    {
      "id": 1,
      "name": "Alice Smith",
      "account_no": "1002938481",
      "bank_name": "Chase Bank"
    }
  ]
}
```

---

### 7. Secure Demonstration Endpoint

* **Route**: `GET /api/user/secure`
* **Authentication Required**: Yes (`Bearer <JWT>`)

#### Request Example
```http
GET /api/user/secure HTTP/1.1
Host: localhost:3000
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

#### Response Example (200 OK)
```json
{
  "user": {
    "id": 2,
    "username": "john",
    "role": "customer"
  }
}
```

---

### 8. Intentionally Vulnerable Demonstration Endpoint *(Training Only)*

* **Route**: `GET /api/user/vulnerable`
* **Authentication Required**: **No** *(Intentionally Vulnerable)*

#### Request Example
```http
GET /api/user/vulnerable HTTP/1.1
Host: localhost:3000
```

#### Response Example (200 OK)
```json
{
  "warning": "INTENTIONALLY VULNERABLE DEMONSTRATION ENDPOINT (TRAINING ONLY)",
  "user": {
    "id": 2,
    "username": "john.doe",
    "role": "customer",
    "fullname": "John Doe",
    "email": "john.doe@novatrust.com",
    "account_no": "1002938475",
    "balance": 12450.75
  }
}
```

#### Security Notes
* **WARNING**: Intentionally bypasses authentication for security training and demonstration purposes (OWASP A07: Identification and Authentication Failures).

---

## Error Handling Specifications

When authentication fails on protected endpoints, the API returns `401 Unauthorized` with specific JSON payload error messages:

| Scenario | HTTP Status | Response Payload |
| :--- | :---: | :--- |
| **Missing Authorization Header** | `401 Unauthorized` | `{"error": "Authorization token is missing."}` |
| **Invalid / Malformed Token** | `401 Unauthorized` | `{"error": "Invalid token."}` |
| **Expired Token** | `401 Unauthorized` | `{"error": "Token has expired."}` |
