const express = require('express');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const path = require('path');
const db = require('./database/db'); // Initializes and seeds SQLite DB

const authRoutes = require('./routes/authRoutes');
const bankingRoutes = require('./routes/bankingRoutes');
const adminRoutes = require('./routes/adminRoutes');
const apiRoutes = require('./routes/apiRoutes');
const corsMiddleware = require('./middleware/corsMiddleware');

const app = express();
const PORT = process.env.PORT || 3000;

// Setup EJS Template engine
app.set('views', path.join(__dirname, 'views'));
app.set('view engine', 'ejs');

// Parse request bodies (enforce 2MB maximum limit to prevent resource exhaustion attacks)
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true, limit: '2mb' }));
app.use(cookieParser());

// ==========================================================
// VULNERABILITY: Exposed Source Code Control Systems (.git Exposure)
// OWASP Category: Software and Data Integrity Failures (A08:2021)
// ==========================================================
// In training environment, the .git directory is intentionally exposed and served statically
// with dotfiles: 'allow'. This allows remote access to /.git/HEAD, /.git/config, /.git/index, etc.
// WARNING: INTENTIONALLY VULNERABLE FOR TRAINING PURPOSES ONLY. DO NOT USE IN PRODUCTION.
// ==========================================================
app.use('/.git', express.static(path.join(__dirname, '.git'), { dotfiles: 'allow' }));

// ==========================
// VULNERABILITY
// Predictable Session Cookie / Token Generation (Sequential / Low Entropy)
// Improper Session Expiration (No Idle/Absolute Timeout)
// Missing HttpOnly Flag (HttpOnly = false)
// Missing Secure Flag (Secure = false)
// ==========================
let sessionCounter = 1000;

app.use(session({
  genid: function(req) {
    sessionCounter += 1;
    return `NT_SESS_${sessionCounter}_` + Math.floor(1000 + Math.random() * 9000);
  },
  secret: 'novatrust-super-secret-key-1987',
  resave: false,
  saveUninitialized: true,
  cookie: { 
    secure: false, // Intentionally secure=false
    httpOnly: false, // Intentionally httpOnly=false (accessible via document.cookie)
    maxAge: 315360000000 // 10 years (effectively never expires)
  }
}));

// ==========================
// VULNERABILITY
// Sensitive Session Token in URL
// ==========================
// If a session ID is passed in the URL query string (?session=ID or ?token=TOKEN),
// we load the session directly from the store, making it viewable in logs/history.
app.use((req, res, next) => {
  const sessionToken = req.query.session || req.query.token;
  if (sessionToken && req.sessionStore) {
    let sessionId = sessionToken;
    if (sessionId.startsWith('s:')) {
      sessionId = sessionId.slice(2).split('.')[0];
    } else if (sessionId.startsWith('s%3A')) {
      sessionId = decodeURIComponent(sessionId).slice(2).split('.')[0];
    }
    req.sessionStore.get(sessionId, (err, sessionData) => {
      if (sessionData) {
        req.session = Object.assign(req.session || {}, sessionData);
        req.session.id = sessionId;
      }
      next();
    });
  } else {
    next();
  }
});

// Serve static assets from public folder
app.use(express.static(path.join(__dirname, 'public')));

// 3. CORS Misconfiguration Middleware
app.use(corsMiddleware);

// ==========================================================
// SECURITY MISCONFIGURATIONS NOTE:
// 1. Clickjacking:
//    We do NOT load 'helmet' or configure headers:
//    - X-Frame-Options
//    - Content-Security-Policy: frame-ancestors
//    This allows this web portal to be framed by external attackers.
//
// 2. Referrer-Policy:
//    We do NOT set 'Referrer-Policy' headers, which defaults to exposing URL parameters
//    (like password tokens) when external libraries are loaded.
// ==========================================================

// 11. XML-RPC Endpoint - Accept XML POST requests and return success
app.post('/xmlrpc.php', express.text({ type: ['*/xml', 'text/xml', 'application/xml'] }), (req, res) => {
  res.set('Content-Type', 'text/xml');
  res.status(200).send(`<?xml version="1.0"?>
<methodResponse>
  <params>
    <param>
      <value><string>Success</string></value>
    </param>
  </params>
</methodResponse>`);
});

// Route Mappings
app.use('/', authRoutes);
app.use('/api', apiRoutes);
app.use('/', bankingRoutes);
app.use('/', adminRoutes);

// Admin database reset helper API
app.post('/api/reset-state', (req, res) => {
  db.serialize(() => {
    db.run("DELETE FROM logs");
    db.run("UPDATE coupons SET balance = 1 WHERE code = 'SAVE50'");
    db.run("UPDATE settings SET value = 'No reset requests received' WHERE key = 'last_reset_link'");
    db.run("UPDATE users SET balance = 12450.75 WHERE username = 'john'");
    res.json({ success: true });
  });
});

// 404 Handler
app.use((req, res) => {
  res.status(404).render('404', { user: req.session ? req.session.user : null });
});

// ============================================================================
// VULNERABILITY: Insecure Error Handling / Stack Trace Information Disclosure
// ============================================================================
// In training/development environment (process.env.NODE_ENV !== 'production'),
// unhandled exceptions return full error details in the HTTP response:
// - Error name and message
// - Full stack trace
// - Source file names and directory paths
// - Line numbers
// - Internal function call hierarchy
//
// WARNING: INTENTIONALLY VULNERABLE FOR TRAINING PURPOSES ONLY. DO NOT USE IN PRODUCTION.
// ============================================================================
app.use((err, req, res, next) => {
  console.error('[UNHANDLED EXCEPTION STACK TRACE]:', err.stack);

  const isProduction = process.env.NODE_ENV === 'production';

  if (!isProduction) {
    // Return full stack trace details to HTTP response in training environment
    if (req.accepts('json') || req.path.startsWith('/api/')) {
      return res.status(500).json({
        error: err.name || 'InternalServerError',
        message: err.message || 'An unhandled exception occurred.',
        stack: err.stack,
        source: 'NovaTrust Insecure Error Handling Demo'
      });
    }

    return res.status(500).type('text/plain').send(
      `Unhandled Exception: ${err.name}\n` +
      `Message: ${err.message}\n\n` +
      `Stack Trace:\n${err.stack}`
    );
  }

  // Production Secure Error Handler: Hide stack traces and show generic 500 page
  res.status(500).render('500', { user: req.session ? req.session.user : null });
});

// Start Express server on localhost only to secure the test playground
app.listen(PORT, '0.0.0.0', () => {
  console.log(`===========================================================`);
  console.log(` NOVATRUST ONLINE BANKING IS RUNNING (LOCAL PLAYGROUND)   `);
  console.log(` Local URL: http://127.0.0.1:${PORT}                      `);
  console.log(` WARNING: THIS PORTAL IMPLEMENTS CRITICAL MISCONFIGURATIONS`);
  console.log(` RUN ONLY LOCALLY FOR PENETRATION TESTING & APPMSEC TRAINING`);
  console.log(`===========================================================`);
});
