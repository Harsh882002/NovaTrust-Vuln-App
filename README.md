# NovaTrust Bank 🛡️

NovaTrust Bank is a production-looking internet banking web application designed specifically to demonstrate security vulnerabilities related to **OWASP Security Misconfiguration (A05:2021)**. 

To users and auditors, this looks like a professional financial portal featuring responsive design, transactional workflows, analytics dashboards, and admin control lists. Behind the scenes, multiple configuration lapses exist for security analysts to discover during AppSec training, audits, and SOP writing.

> [!CAUTION]
> **WARNING: RUN ONLY LOCALLY.**
> NovaTrust Bank is intentionally vulnerable. It binds strictly to `127.0.0.1` (localhost) on port `3000` to prevent exposure. Do not host this application on the public internet or production-accessible servers.

---

## 🚀 Installation & Running

### Prerequisites
- [Node.js](https://nodejs.org/) (v16+)

### Step-by-Step Launch
1. Open a terminal and navigate to the project directory:
   ```bash
   cd NovaTrust-Bank
   ```
2. Install the application dependencies:
   ```bash
   npm install
   ```
3. Start the application:
   ```bash
   npm start
   ```
4. Access the web portal in your browser:
   `http://localhost:3000`

---

## 🗄️ Sample Database & Seed Accounts

On initial launch, a SQLite database file `novatrust.sqlite` is automatically generated and seeded with data.

### Seeding Summary:
- **Default Retail User**:
  - **Username**: `john`
  - **Password**: `password123`
  - **Account Number**: `1002938475`
  - **Balance**: `$12,450.75`
  - **Card Number**: `4532 9812 3456 7890` (ATM PIN: `1987`)
  - **Transactions**: 30 realistic entries (salary, rents, coffee, supermarkets) to match balance history.
- **Default Admin User**:
  - **Username**: `admin`
  - **Password**: `admin123`
- **Default Voucher**:
  - **Voucher Code**: `SAVE50` (Redeems $50.00 to account balance)

---

## 🔍 Vulnerability Map (Security Misconfigurations)

This section maps each implemented vulnerability, explaining where it is coded and how a penetration tester would verify it.

### 1. Predictable Session Token Generation & Session Mismanagement
- **Location**: [server.js](file:///d:/security_misconfiguration/NovaTrust-Bank/server.js) (Line 30)
- **Code Detail**: The application overrides default session ID generation with a custom `genid` function using a sequential counter prefix combined with low-entropy pseudo-random numbers (`NT_SESS_<counter>_<4-digit-rand>`). Additionally, session cookies miss `httpOnly` and `secure` flags and have a 10-year lifetime.
- **Test Method**: Inspect the set `connect.sid` cookie value across multiple new sessions or requests. Notice the predictable format and sequential counter increment.

### 2. Weak Encryption / Obfuscation of Session Cookie (`auth_token`)
- **Location**: [authController.js](file:///d:/security_misconfiguration/NovaTrust-Bank/controllers/authController.js#L55-L63) & [authMiddleware.js](file:///d:/security_misconfiguration/NovaTrust-Bank/middleware/authMiddleware.js#L17-L22)
- **Code Detail**: On successful login, the server generates a secondary `auth_token` cookie containing a JSON payload with `userId`, `username`, and `role`. It encodes the payload using unencrypted Base64 (`Buffer.from(payload).toString('base64')`) without signature verification.
- **Test Method**: Inspect the `auth_token` cookie value in the browser developer tools (e.g. `auth_token=eyJ1c2VySWQiOjEsInVzZXJuYW1lIjoiam9obiIsInJvbGUiOiJ1c2VyIn0=`). Decode the string using `atob()` or `Buffer.from(..., 'base64')` to reveal the plaintext JSON object, or edit `"role":"user"` to `"role":"admin"` to escalate privileges.

### 3. Clickjacking
- **Location**: [server.js](file:///d:/security_misconfiguration/NovaTrust-Bank/server.js)
- **Code Detail**: The application does not load header configuration middlewares (like `helmet`) and fails to send the `X-Frame-Options` or `Content-Security-Policy: frame-ancestors` headers.
- **Test Method**: Try loading this site inside an iframe element on a test HTML page. It will load successfully, indicating susceptibility to clickjacking attacks.

### 2. Cross Domain Referer Leakage
- **Location**: [reset-password.ejs](file:///d:/security_misconfiguration/NovaTrust-Bank/views/public/reset-password.ejs) (Line 10)
- **Code Detail**: The page accepts the password reset token in the query parameters. It requests the jQuery library from `code.jquery.com` without setting a `Referrer-Policy` header.
- **Test Method**: Trigger a reset request, click the link, and check the browser network panel. The request headers sent to `code.jquery.com` include your reset token in the `Referer` parameter.

### 3. CORS Misconfiguration (Origin Reflection + Credentials)
- **Location**: [corsMiddleware.js](file:///d:/security_misconfiguration/NovaTrust-Bank/middleware/corsMiddleware.js)
- **Code Detail**: The CORS middleware dynamically sets `Access-Control-Allow-Origin` to the requesting client's `Origin` header while allowing credentials (`Access-Control-Allow-Credentials: true`).
- **Test Method**: Send an API request using curl with a custom origin header:
  ```bash
  curl -H "Origin: http://evil-attacker.com" -I http://localhost:3000/dashboard
  ```

### 4. Execute After Redirect (EAR)
- **Location**: [authController.js](file:///d:/security_misconfiguration/NovaTrust-Bank/controllers/authController.js) (Line 39)
- **Code Detail**: Upon a successful login, the controller redirects the response to `/dashboard` but continues to write database logs because of a missing return statement.
- **Test Method**: Review the server output log on login or check the logs table in the admin panel. The statement "Sensitive operation executed after redirect" runs and writes to the DB.

### 5, 6 & 8. Host/X-Forwarded-Host Injection & Password Reset Poisoning
- **Location**: [authController.js](file:///d:/security_misconfiguration/NovaTrust-Bank/controllers/authController.js) (Line 126)
- **Code Detail**: The password reset workflow resolves host domains by referencing `req.headers['x-forwarded-host']` or `req.headers.host` directly without domain checks.
- **Test Method**: Send a forgot password request with custom headers:
  ```bash
  curl -X POST -H "X-Forwarded-Host: evil-attacker.com" -d "email=john.doe@novatrust.com" http://localhost:3000/forgot-password
  ```
  The generated reset link will lead to the spoofed domain.

### 7. Web Cache Poisoning
- **Location**: [profile.ejs](file:///d:/security_misconfiguration/NovaTrust-Bank/views/authenticated/profile.ejs) (Line 41)
- **Code Detail**: The server reflects the requesting host in the dashboard connection stats under "Server Target Domain" without sanitization.
- **Test Method**: Access the settings page with a modified Host header via proxy. The modified host reflects in the DOM.

### 9. Private Virtual Host Bypass
- **Location**: [adminController.js](file:///d:/security_misconfiguration/NovaTrust-Bank/controllers/adminController.js) (Line 6)
- **Code Detail**: The administration panel `/admin` restricts query access solely by validating if `host === 'admin.localhost'`. Standard credentials are not required.
- **Test Method**: Run curl requests modifying the host parameters:
  ```bash
  curl -H "Host: admin.localhost" http://localhost:3000/admin
  ```

### 10. robots.txt Exposition
- **Location**: [robots.txt](file:///d:/security_misconfiguration/NovaTrust-Bank/robots.txt)
- **Code Detail**: Configured paths disclose restricted folders `/backups`, `/uploads`, and `/config`, exposing system folder names to attackers.

### 11. XMLRPC Interface
- **Location**: [server.js](file:///d:/security_misconfiguration/NovaTrust-Bank/server.js) (Line 52)
- **Code Detail**: The path `/xmlrpc.php` is active, accepting XML payloads and returning a `Success` message response.
- **Test Method**: Send POST requests to `/xmlrpc.php` to verify.

### 12. Race Condition (Balance Coupon Credits)
- **Location**: [bankingController.js](file:///d:/security_misconfiguration/NovaTrust-Bank/controllers/bankingController.js) (Line 179)
- **Code Detail**: Coupon checks and balance modifications occur inside a `setTimeout` delay block without database transaction locking.
- **Test Method**: Launch multiple simultaneous requests to `/redeem` with the code `SAVE50`. The coupon will be successfully processed multiple times, increasing john's balance beyond the $50 limit.

---

## 📦 OWASP A06:2021 – Vulnerable and Outdated Components

### Overview & Security Risks
OWASP A06:2021 highlights risks associated with using software components (libraries, frameworks, dependencies) with known security advisories or outdated version baselines. Software Supply Chain attacks often exploit unpatched components to execute code, tamper with application state, or leak sensitive data.

### Component Inventory & Auditing Features
NovaTrust Bank includes educational pages and tools for component inventory review:
- **Public Installed Components Page**: Navigating to `/installed-components` lists active dependencies, current version baselines, release dates, and security tracking metrics.
- **Technology Stack Version Disclosure**: The `/about` page displays active framework, database driver, and client library versions.
- **Admin Dependency Review**: Administrators can inspect system software packages at `/admin/components`.
- **Simulated Security Scanner Report**: `/scanner-report` provides an interactive mock report demonstrating how automated tools evaluate software supply chains.

### Running Security Audits
To evaluate node package dependencies against the npm advisory registry:
```bash
npm run audit
```

### Educational Overview of Security Scanning Tools
- **`npm audit`**: Analyzes the project's dependency tree (`package.json` and `package-lock.json`) against the npm public vulnerability database to report known security advisories.
- **OWASP Dependency-Check**: An open-source Software Bill of Materials (SBOM) and dependency analysis tool that identifies project dependencies and checks if there are any known, publicly disclosed vulnerabilities (CVEs).
- **Snyk & Dependabot**: Automated developer security tools that continuously monitor repositories, raise pull requests for outdated/vulnerable packages, and enforce dependency security policies in CI/CD pipelines.


#   N o v a T r u s t - V u l n - A p p  
 