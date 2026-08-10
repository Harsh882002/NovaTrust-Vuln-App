const db = require('../database/db');

// Render public index/home page
exports.getHome = (req, res) => {
  res.render('public/home', { user: req.session.user });
};

// Render public static pages
exports.getAbout = (req, res) => {
  const pkg = require('../package.json');
  const techStack = {
    expressVersion: pkg.dependencies.express || '4.19.2',
    nodeVersion: process.version,
    bootstrapVersion: '5.3.3',
    jQueryVersion: '3.7.1',
    sqliteVersion: '5.1.7'
  };
  res.render('public/about', { user: req.session.user, techStack });
};

// Component Inventory Page for OWASP A06 Educational Module
exports.getInstalledComponents = (req, res) => {
  const pkg = require('../package.json');
  const components = [
    { name: 'express', version: pkg.dependencies.express || '4.19.2', latestVersion: '4.19.2', status: 'Up to Date', releaseDate: '2024-03-25', knownCves: 'None' },
    { name: 'ejs', version: pkg.dependencies.ejs || '3.1.10', latestVersion: '3.1.10', status: 'Up to Date', releaseDate: '2024-02-18', knownCves: 'None' },
    { name: 'sqlite3', version: pkg.dependencies.sqlite3 || '5.1.7', latestVersion: '5.1.7', status: 'Up to Date', releaseDate: '2023-11-10', knownCves: 'None' },
    { name: 'express-session', version: pkg.dependencies['express-session'] || '1.18.0', latestVersion: '1.18.0', status: 'Up to Date', releaseDate: '2024-01-12', knownCves: 'None' },
    { name: 'cookie-parser', version: pkg.dependencies['cookie-parser'] || '1.4.6', latestVersion: '1.4.6', status: 'Up to Date', releaseDate: '2022-04-14', knownCves: 'None' },
    { name: 'Bootstrap (Frontend)', version: '5.3.3', latestVersion: '5.3.3', status: 'Up to Date', releaseDate: '2024-02-20', knownCves: 'None' },
    { name: 'jQuery (Frontend)', version: '3.7.1', latestVersion: '3.7.1', status: 'Up to Date', releaseDate: '2023-08-28', knownCves: 'None' }
  ];
  res.render('public/installed-components', { user: req.session.user, components });
};

// Simulated Dependency Scanner Security Report (Static Data Demonstration)
exports.getScannerReport = (req, res) => {
  const scanReport = {
    scanTime: new Date().toISOString(),
    toolName: 'NovaTrust AppSec Inventory Scanner',
    totalDependencies: 7,
    vulnerabilitiesFound: 0,
    summary: 'All production components align with safe version baselines.',
    packages: [
      { name: 'express', version: '4.19.2', severity: 'Info', advisory: 'Core Web Framework - Standard baseline checked' },
      { name: 'ejs', version: '3.1.10', severity: 'Info', advisory: 'Template Engine - Standard baseline checked' },
      { name: 'sqlite3', version: '5.1.7', severity: 'Info', advisory: 'Database Driver - Standard baseline checked' },
      { name: 'express-session', version: '1.18.0', severity: 'Info', advisory: 'Session Middleware - Standard baseline checked' },
      { name: 'cookie-parser', version: '1.4.6', severity: 'Info', advisory: 'Cookie Parsing - Standard baseline checked' }
    ]
  };
  res.render('public/scanner-report', { user: req.session.user, scanReport });
};

exports.getContact = (req, res) => {
  res.render('public/contact', { user: req.session.user });
};

exports.getFaq = (req, res) => {
  res.render('public/faq', { user: req.session.user });
};

exports.getProducts = (req, res) => {
  // Can render cards, loans, insurance, investments based on path parameter or generic page
  const page = req.path.split('/')[1] || 'personal-banking';
  res.render('public/products', { 
    user: req.session.user, 
    productType: page.replace('-', ' ').replace(/\b\w/g, c => c.toUpperCase()) 
  });
};

// Login GET
exports.getLogin = (req, res) => {
  if (req.session.user) {
    return res.redirect('/dashboard');
  }
  res.render('public/login', { error: null, success: req.query.success });
};

// Login POST - VULNERABILITY: Execute After Redirect (EAR)
// ==========================
// VULNERABILITY
// Weak "Encryption" / Obfuscation of Session Cookie (Base64 Encoded Payload)
// Session Fixation (The pre-authentication session ID is reused after successful login)
// Concurrent Logins (Multiple active sessions for the same user are allowed)
// Cookie-Based Authorization (Sets the client-controlled 'role' cookie)
// ==========================
exports.postLogin = (req, res) => {
  const { username, password } = req.body;
  
  db.get('SELECT * FROM users WHERE username = ? AND password = ?', [username, password], (err, row) => {
    if (err) {
      return res.render('public/login', { error: 'System database error.', success: null });
    }
    
    if (row) {
      const userRole = row.username === 'admin' ? 'admin' : 'user';

      // VULNERABILITY: Weak Encryption / Obfuscation of Session Token
      // Encodes user session details using plain Base64 (easily decoded by anyone)
      const payload = JSON.stringify({
        userId: row.id,
        username: row.username,
        role: userRole
      });
      const weakToken = Buffer.from(payload).toString('base64');
      res.cookie('auth_token', weakToken, { httpOnly: false });

      if (row.username === 'admin') {
        req.session.admin = row;
        // Set the client-controlled role cookie for cookie-based authorization testing
        res.cookie('role', 'admin', { httpOnly: false });
        return res.redirect('/admin');
      }
      
      req.session.user = row;
      // Set the client-controlled role cookie for cookie-based authorization testing
      res.cookie('role', 'user', { httpOnly: false });

      // EAR VULNERABILITY:
      // Redirect user to dashboard
      res.redirect('/dashboard');

      // VULNERABILITY LOGIC: Execution continues on the backend!
      // In production systems, continuing execution without a return allows unauthorized database actions,
      // log tampering, or resources leak. We write EAR message to database logs.
      console.log(`[EAR] Sensitive operation executed after redirect for customer: ${username}`);
      db.run('INSERT INTO logs (message) VALUES (?)', [`Sensitive operation executed after redirect: User ${username} successfully authenticated at ` + new Date().toISOString()]);
      
    } else {
      res.render('public/login', { error: 'Invalid username or password.', success: null });
    }
  });
};

// Register GET
exports.getRegister = (req, res) => {
  res.render('public/register', { error: null });
};

// Register POST
exports.postRegister = (req, res) => {
  const { username, password, email, fullname } = req.body;
  
  if (!username || !password || !email || !fullname) {
    return res.render('public/register', { error: 'All fields are required.' });
  }

  // Generate random account details
  const account_no = Math.floor(1000000000 + Math.random() * 9000000000).toString();
  const card_no = `4532 ${Math.floor(1000 + Math.random()*9000)} ${Math.floor(1000 + Math.random()*9000)} ${Math.floor(1000 + Math.random()*9000)}`;
  const card_expiry = '06/31';
  const card_cvv = Math.floor(100 + Math.random()*900).toString();
  const card_pin = Math.floor(1000 + Math.random()*9000).toString();

  db.run(`INSERT INTO users (username, password, email, fullname, account_no, balance, card_no, card_expiry, card_cvv, card_pin) 
    VALUES (?, ?, ?, ?, ?, 1000.00, ?, ?, ?, ?)`, 
    [username, password, email, fullname, account_no, card_no, card_expiry, card_cvv, card_pin], 
    function(err) {
      if (err) {
        return res.render('public/register', { error: 'Username already taken or database error.' });
      }
      // Redirect to login on success
      res.redirect('/login?success=Account+created+successfully.+Please+sign+in.');
  });
};

// Forgot Password GET
exports.getForgotPassword = (req, res) => {
  res.render('public/forgot-password', { success: null, error: null });
};

// Forgot Password POST - VULNERABILITY: Host Header & X-Forwarded-Host Injection, Password Reset Poisoning
exports.postForgotPassword = (req, res) => {
  const { email } = req.body;
  
  db.get('SELECT * FROM users WHERE email = ?', [email], (err, user) => {
    if (err || !user) {
      // Avoid user enumeration by saying check email, but for testing we show error if not found
      return res.render('public/forgot-password', { error: 'No account registered with this email address.', success: null });
    }
    
    // SECURE IMPLEMENTATION:
    // Avoid trusting client-controlled HTTP headers (Host / X-Forwarded-Host) for generating reset links.
    // Use a statically configured application domain/URL.
    const baseUrl = process.env.APP_URL || 'http://localhost:3000';
    const resetUrl = `${baseUrl}/reset-password?token=${token}`;

    // Update settings table with the last reset link so tester can easily read/click it
    db.run("UPDATE settings SET value = ? WHERE key = 'last_reset_link'", [resetUrl], (updateErr) => {
      if (updateErr) {
        return res.render('public/forgot-password', { error: 'Database update failed.', success: null });
      }

      // Return a simulated email text response so user can see it
      res.render('public/forgot-password', { 
        success: `Password reset email dispatched to ${email}.`, 
        error: null,
        simulatedEmail: {
          to: email,
          subject: 'NovaTrust Bank: Password Reset Link',
          body: `Dear customer, please click the following link to reset your secure banking password: ${resetUrl}`
        }
      });
    });
  });
};

// Reset Password GET - VULNERABILITY: Cross Domain Referer Leakage
exports.getResetPassword = (req, res) => {
  const token = req.query.token;
  if (!token) {
    return res.redirect('/forgot-password');
  }
  res.render('public/reset-password', { token, error: null, success: null });
};

// Reset Password POST
exports.postResetPassword = (req, res) => {
  const { token, newPassword, confirmPassword } = req.body;
  
  if (!newPassword || newPassword !== confirmPassword) {
    return res.render('public/reset-password', { token, error: 'Passwords do not match.', success: null });
  }

  // Update password (simulated update for john)
  db.run('UPDATE users SET password = ? WHERE username = "john"', [newPassword], (err) => {
    if (err) {
      return res.render('public/reset-password', { token, error: 'Failed to update password.', success: null });
    }
    res.render('public/reset-password', { token: null, error: null, success: 'Your password has been reset successfully. Please log in.' });
  });
};

// Logout GET
// ==========================
// VULNERABILITY
// Session Cookie Reuse after Logout
// ==========================
exports.getLogout = (req, res) => {
  // We clear client-side cookies, but do NOT call req.session.destroy()
  res.clearCookie('connect.sid');
  res.clearCookie('role');
  res.clearCookie('auth_token');
  res.redirect('/');
};
