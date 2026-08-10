const db = require('../database/db');

// VULNERABILITY: Private Virtual Host Demo
// Accessing '/admin' checks the Host / X-Forwarded-Host header. If it equals 'admin.localhost',
// we bypass standard authentication and immediately render the Admin Dashboard.
exports.getAdmin = (req, res) => {
  const host = req.headers['x-forwarded-host'] || req.headers.host || '';

  if (host === 'admin.localhost') {
    // Retreive system logs and customers
    db.all('SELECT * FROM logs ORDER BY timestamp DESC LIMIT 30', (err, logs) => {
      db.all('SELECT id, username, fullname, email, account_no, balance FROM users WHERE username != "admin"', (usrErr, users) => {
        res.render('admin/dashboard', {
          host: host,
          logs: logs || [],
          users: users || []
        });
      });
    });
  } else {
    // If not matching virtual host, show 403 Forbidden page
    res.status(403).render('admin/forbidden', {
      host: host,
      error: 'Virtual Host Configuration mismatch.'
    });
  }
};

// Admin customers list
exports.getCustomers = (req, res) => {
  const host = req.headers['x-forwarded-host'] || req.headers.host || '';
  if (host !== 'admin.localhost' && !req.session.admin) {
    return res.status(403).render('admin/forbidden', { host });
  }

  db.all('SELECT * FROM users WHERE username != "admin"', (err, users) => {
    res.render('admin/customers', { users: users || [], host });
  });
};

// Admin transactions & audit logs list
exports.getTransactions = (req, res) => {
  const host = req.headers['x-forwarded-host'] || req.headers.host || '';
  if (host !== 'admin.localhost' && !req.session.admin) {
    return res.status(403).render('admin/forbidden', { host });
  }

  db.all('SELECT * FROM transactions ORDER BY date DESC', (err, transactions) => {
    db.all('SELECT * FROM logs ORDER BY timestamp DESC', (logErr, logs) => {
      res.render('admin/transactions', { transactions: transactions || [], logs: logs || [], host });
    });
  });
};

// Admin Component Inventory & Security Audit View
exports.getComponents = (req, res) => {
  const host = req.headers['x-forwarded-host'] || req.headers.host || '';
  if (host !== 'admin.localhost' && !req.session.admin) {
    return res.status(403).render('admin/forbidden', { host });
  }

  const pkg = require('../package.json');
  const packages = [
    { name: 'express', version: pkg.dependencies.express || '4.19.2', status: 'Active Baseline', description: 'Web application framework' },
    { name: 'ejs', version: pkg.dependencies.ejs || '3.1.10', status: 'Active Baseline', description: 'Embedded JavaScript templating' },
    { name: 'sqlite3', version: pkg.dependencies.sqlite3 || '5.1.7', status: 'Active Baseline', description: 'Asynchronous SQLite3 driver' },
    { name: 'express-session', version: pkg.dependencies['express-session'] || '1.18.0', status: 'Active Baseline', description: 'Session middleware' },
    { name: 'cookie-parser', version: pkg.dependencies['cookie-parser'] || '1.4.6', status: 'Active Baseline', description: 'HTTP cookie parser' }
  ];

  res.render('admin/components', { packages, host });
};
