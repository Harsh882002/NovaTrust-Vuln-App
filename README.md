# NovaTrust Bank 🛡️

NovaTrust Bank is a production-looking modern internet banking web application designed for security testing, penetration testing practice, and AppSec training. It specifically showcases **OWASP Security Misconfigurations (A05:2021)**, **Vulnerable Components (A06:2021)**, **Software and Data Integrity Failures (A08:2021)**, and interactive mobile/API security flaw demonstrations.

While the application features a polished user interface—complete with user dashboards, transfer workflows, statement generation, profile management, and an administration panel—it intentionally contains realistic misconfigurations and security flaws for security research and training.

---

> [!CAUTION]
> **WARNING: RUN ONLY LOCALLY IN A ISOLATED TEST ENVIRONMENT.**
> NovaTrust Bank is intentionally vulnerable. Do NOT deploy this application on public servers, staging environments, or production networks. Keep it restricted to localhost (`127.0.0.1`).

---

## 🛠️ Features & Technical Overview

- **Banking Portal**: Account summaries, money transfers, statement views, beneficiary management, and coupon redemption.
- **Admin Control Panel**: Customer management, transaction auditing, dependency inventory, and log viewing.
- **API Engine**: REST API with JWT authentication, mobile OTP verification endpoints, and file upload handlers.
- **Vulnerability Demonstrator Pages**: Interactive pages comparing **Vulnerable vs. Secure** implementations for OTP verification, file uploads, open redirects, and error handling.
- **Embedded Database**: Local SQLite database auto-created and pre-seeded with sample users, financial records, and vouchers.

---

## 🚀 Quick Start Guide

### Prerequisites
- [Node.js](https://nodejs.org/) (v16 or higher)
- [npm](https://www.npmjs.com/)

### Running locally

1. **Clone the repository**:
   ```bash
   git clone https://github.com/Harsh882002/NovaTrust-Vuln-App.git
   cd NovaTrust-Vuln-App
   ```

2. **Install dependencies**:
   ```bash
   npm install
   ```

3. **Start the application**:
   ```bash
   npm start
   ```

4. **Access the application**:
   Navigate to [http://localhost:3000](http://localhost:3000) in your web browser.

---

## 🗄️ Pre-seeded Test Accounts

The SQLite database (`novatrust.sqlite`) auto-seeds the following accounts on first launch:

| Account Type | Username / Credentials | Context / Notes |
| :--- | :--- | :--- |
| **Retail User** | `john` / `password123` | Account: `1002938475` \| Balance: `$12,450.75` |
| **Admin User** | `admin` / `admin123` | Portal access at `/admin` (or via host header manipulation) |
| **Voucher Code**| `SAVE50` | Adds $50.00 credit to user balance (Target for Race Conditions) |

---

## 🔍 Detailed Vulnerability Map & Test Guide

Below is the comprehensive list of vulnerabilities implemented in NovaTrust Bank, categorized by OWASP risk areas:

### 1. Predictable Session ID & Mismanaged Cookies
- **Location**: [server.js](file:///d:/security_misconfiguration/NovaTrust-Bank/server.js#L42-L57)
- **Vulnerability**: Express session IDs use a sequential integer counter combined with low-entropy random numbers (`NT_SESS_<counter>_<rand>`). Cookies lack `httpOnly` and `secure` flags and have a 10-year expiration time (`maxAge: 315360000000`).
- **How to Test**:
  1. Open Developer Tools -> Application -> Cookies.
  2. Note the format of `connect.sid`. Create multiple logins/sessions to observe the predictable counter increments.
  3. Notice `HttpOnly` and `Secure` columns are unchecked, allowing JavaScript snippet theft via `document.cookie`.

### 2. Weak Base64 Session Token Cookie (`auth_token`)
- **Location**: [authController.js](file:///d:/security_misconfiguration/NovaTrust-Bank/controllers/authController.js#L55-L63) & [authMiddleware.js](file:///d:/security_misconfiguration/NovaTrust-Bank/middleware/authMiddleware.js#L17-L22)
- **Vulnerability**: On login, a secondary cookie named `auth_token` stores raw user identity encoded only in Base64 without signature checking.
- **How to Test**:
  1. Inspect the `auth_token` cookie after logging in.
  2. Base64 decode the string: `Buffer.from(cookie, 'base64').toString('ascii')`.
  3. Modify `"role":"user"` to `"role":"admin"`, re-encode to Base64, set the cookie in your browser, and bypass privilege controls.

### 3. Exposed `.git` Version Control System (OWASP A08:2021)
- **Location**: [server.js](file:///d:/security_misconfiguration/NovaTrust-Bank/server.js#L33)
- **Vulnerability**: The static file middleware serves the `.git` directory (`dotfiles: 'allow'`), exposing raw repository metadata, commit histories, configuration files, and internal source code.
- **How to Test**:
  1. Request `http://localhost:3000/.git/HEAD` or `http://localhost:3000/.git/config`.
  2. Use tools like `git-dumper` or curl to fetch remote Git index files and reconstruct source files.

### 4. CORS Misconfiguration (Wildcard Reflection + Credentials)
- **Location**: [corsMiddleware.js](file:///d:/security_misconfiguration/NovaTrust-Bank/middleware/corsMiddleware.js)
- **Vulnerability**: Reflects any incoming `Origin` header while returning `Access-Control-Allow-Credentials: true`.
- **How to Test**:
  1. Execute a curl request supplying an arbitrary attacker domain:
     ```bash
     curl -H "Origin: http://attacker.com" -I http://localhost:3000/dashboard
     ```
  2. Observe response headers returning `Access-Control-Allow-Origin: http://attacker.com` and `Access-Control-Allow-Credentials: true`.

### 5. Private Virtual Host Bypass (Host Header Manipulation)
- **Location**: [adminController.js](file:///d:/security_misconfiguration/NovaTrust-Bank/controllers/adminController.js#L6)
- **Vulnerability**: The `/admin` portal grants full administrative privileges if the incoming HTTP `Host` header equals `admin.localhost`, bypassing authentication checks.
- **How to Test**:
  1. Send a request without admin credentials:
     ```bash
     curl -H "Host: admin.localhost" http://localhost:3000/admin
     ```
  2. Access administrative panels and view sensitive user metrics.

### 6. Host Header & Password Reset Poisoning
- **Location**: [authController.js](file:///d:/security_misconfiguration/NovaTrust-Bank/controllers/authController.js#L126)
- **Vulnerability**: Password reset links construct links using unvalidated header values from `req.headers['x-forwarded-host']` or `req.headers.host`.
- **How to Test**:
  1. Trigger password reset via `POST /forgot-password` with header `X-Forwarded-Host: evil-phishing.com`.
  2. Check the system log or last reset link; the output reset URL points to `http://evil-phishing.com/reset-password?token=...`.

### 7. Clickjacking (Missing Defensive Headers)
- **Location**: [server.js](file:///d:/security_misconfiguration/NovaTrust-Bank/server.js)
- **Vulnerability**: Missing `X-Frame-Options` and `Content-Security-Policy: frame-ancestors` headers.
- **How to Test**:
  1. Create an HTML file containing `<iframe src="http://localhost:3000/login"></iframe>`.
  2. Open the file in a browser; the application renders inside the frame without restriction.

### 8. Cross-Domain Referer Leakage
- **Location**: [reset-password.ejs](file:///d:/security_misconfiguration/NovaTrust-Bank/views/public/reset-password.ejs#L10)
- **Vulnerability**: Query string tokens on sensitive pages (e.g., reset tokens) leak via the HTTP `Referer` header when fetching third-party resources (like external scripts/CDNs) without a `Referrer-Policy` header.
- **How to Test**:
  1. Open a reset URL: `http://localhost:3000/reset-password?token=SECRET_RESET_TOKEN`.
  2. Check browser Developer Tools -> Network -> Header analysis for outgoing external CDN requests. The `Referer` header contains the full token string.

### 9. Race Condition in Coupon Redemption
- **Location**: [bankingController.js](file:///d:/security_misconfiguration/NovaTrust-Bank/controllers/bankingController.js#L179)
- **Vulnerability**: Voucher validation and database credit updates execute asynchronously without transactional locks.
- **How to Test**:
  1. Use Turbo Intruder or concurrent curl commands to send 10 parallel HTTP POST requests to `/redeem` with `code=SAVE50`.
  2. Account balance increments by $50 multiple times instead of once.

### 10. Stack Trace & Information Disclosure (Insecure Error Handling)
- **Location**: [server.js](file:///d:/security_misconfiguration/NovaTrust-Bank/server.js#L153-L174) & [debugController.js](file:///d:/security_misconfiguration/NovaTrust-Bank/controllers/debugController.js)
- **Vulnerability**: In development mode (`NODE_ENV !== 'production'`), unhandled runtime exceptions emit full stack traces, system paths, line numbers, and framework internals.
- **How to Test**:
  1. Access `/api/debug/vulnerable` or trigger a database error.
  2. View JSON or plaintext responses containing detailed stack traces and system directories.

### 11. Execute After Redirect (EAR)
- **Location**: [authController.js](file:///d:/security_misconfiguration/NovaTrust-Bank/controllers/authController.js#L39)
- **Vulnerability**: Missing return statement after `res.redirect()` allows subsequent database writes and logging operations to execute even after a redirect status header is sent.
- **How to Test**:
  1. Monitor server logs while performing redirected requests to observe post-redirect execution entries.

### 12. Uncontrolled Resource Exhaustion (File Upload Memory Consumption)
- **Location**: [uploadController.js](file:///d:/security_misconfiguration/NovaTrust-Bank/controllers/uploadController.js)
- **Vulnerability**: Vulnerable upload endpoints accept large files into memory without stream limits or type sanitization.
- **How to Test**:
  1. Navigate to `/api/upload/vulnerable` or `/upload-center`.
  2. Upload large files to analyze memory spikes vs. the rate-limited `/api/upload/secure` route.

---

## 🛠️ OWASP A06:2021 – Component Audit & Inventory Tools

NovaTrust Bank integrates features for auditing vulnerable and outdated components:

- **Public Component Registry**: View dependency baselines at `/installed-components`.
- **Admin Package Auditor**: Audit production libraries at `/admin/components`.
- **Interactive Security Report**: Inspect simulated automated vulnerability scanner outputs at `/scanner-report`.
- **NPM Security Audit**:
  ```bash
  npm run audit
  ```

---

## 🧪 Interactive Vulnerability Demonstrators & API Test Suite

The application includes side-by-side comparative endpoints designed for testing:

| Feature Area | Vulnerable Endpoint | Secure Endpoint |
| :--- | :--- | :--- |
| **Mobile OTP Verification** | `POST /api/verify-otp/vulnerable` | `POST /api/verify-otp/secure` |
| **File Upload Stream** | `POST /api/upload/vulnerable` | `POST /api/upload/secure` |
| **URL Redirection** | `GET /api/redirect/vulnerable?url=...` | `GET /api/redirect/secure?url=...` |
| **Debug / Error Handling** | `GET /api/debug/vulnerable` | `GET /api/debug/secure` |
| **Git Meta Control** | Direct access to `/.git/` | `GET /api/git/secure` |

---

## 📄 Disclaimer & Licensing

NovaTrust Bank is created strictly for security training, educational demonstrations, and vulnerability testing in controlled environments. Unauthorized testing against target systems without explicit authorization is illegal.

License: MIT