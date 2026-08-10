const jwt = require('jsonwebtoken');
const db = require('../database/db');

const JWT_SECRET = process.env.JWT_SECRET || 'novatrust-jwt-secret-key-2026-supersecret';

/**
 * POST /api/login
 * Validates credentials and returns signed JWT
 */
exports.postLogin = (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password are required.' });
  }

  db.get('SELECT * FROM users WHERE username = ? AND password = ?', [username, password], (err, user) => {
    if (err) {
      return res.status(500).json({ error: 'Database error.' });
    }

    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials.' });
    }

    const role = user.username === 'admin' ? 'admin' : 'customer';

    const token = jwt.sign(
      {
        id: user.id,
        username: user.username,
        role: role
      },
      JWT_SECRET,
      { expiresIn: '1h' }
    );

    return res.status(200).json({
      token: token,
      user: {
        id: user.id,
        username: user.username,
        role: role
      }
    });
  });
};

/**
 * GET /api/user/profile
 * Protected route - returns authenticated user's profile
 */
exports.getUserProfile = (req, res) => {
  const userId = req.user.id;

  db.get('SELECT id, username, email, fullname, account_no, balance FROM users WHERE id = ?', [userId], (err, user) => {
    if (err || !user) {
      return res.status(404).json({ error: 'User profile not found.' });
    }

    res.status(200).json({
      success: true,
      profile: user
    });
  });
};

/**
 * GET /api/account-summary
 * Protected route - returns authenticated user's account summary
 */
exports.getAccountSummary = (req, res) => {
  const userId = req.user.id;

  db.get('SELECT account_no, balance, fullname, email FROM users WHERE id = ?', [userId], (err, user) => {
    if (err || !user) {
      return res.status(404).json({ error: 'Account details not found.' });
    }

    res.status(200).json({
      success: true,
      account: {
        account_number: user.account_no,
        account_type: 'Savings & Checking',
        currency: 'USD',
        balance: user.balance,
        account_holder: user.fullname,
        email: user.email,
        status: 'Active'
      }
    });
  });
};

/**
 * GET /api/transactions
 * Protected route - returns authenticated user's transactions
 */
exports.getTransactions = (req, res) => {
  const userId = req.user.id;

  db.all('SELECT id, date, description, type, amount, balance_after FROM transactions WHERE user_id = ? ORDER BY id DESC', [userId], (err, rows) => {
    if (err) {
      return res.status(500).json({ error: 'Failed to retrieve transactions.' });
    }

    res.status(200).json({
      success: true,
      count: rows ? rows.length : 0,
      transactions: rows || []
    });
  });
};

/**
 * POST /api/transfer
 * Protected route - executes funds transfer
 */
exports.postTransfer = (req, res) => {
  const userId = req.user.id;
  const { recipient_account, amount, description } = req.body;

  const transferAmount = parseFloat(amount);
  if (!recipient_account || isNaN(transferAmount) || transferAmount <= 0) {
    return res.status(400).json({ error: 'Valid recipient account and positive transfer amount are required.' });
  }

  db.get('SELECT balance FROM users WHERE id = ?', [userId], (err, user) => {
    if (err || !user) {
      return res.status(404).json({ error: 'Sender user not found.' });
    }

    if (user.balance < transferAmount) {
      return res.status(400).json({ error: 'Insufficient funds.' });
    }

    const newBalance = user.balance - transferAmount;
    const date = new Date().toISOString().replace('T', ' ').substring(0, 16);
    const desc = description || `Transfer to account ${recipient_account}`;

    db.serialize(() => {
      db.run('UPDATE users SET balance = ? WHERE id = ?', [newBalance, userId]);
      db.run(
        'INSERT INTO transactions (user_id, date, description, type, amount, balance_after) VALUES (?, ?, ?, ?, ?, ?)',
        [userId, date, desc, 'Debit', transferAmount, newBalance]
      );
    });

    res.status(200).json({
      success: true,
      message: 'Transfer processed successfully.',
      transfer: {
        sender_id: userId,
        recipient_account,
        amount: transferAmount,
        remaining_balance: newBalance,
        timestamp: date
      }
    });
  });
};

/**
 * GET /api/beneficiaries
 * Protected route - returns authenticated user's beneficiaries
 */
exports.getBeneficiaries = (req, res) => {
  const userId = req.user.id;

  db.all('SELECT id, name, account_no, bank_name FROM beneficiaries WHERE user_id = ?', [userId], (err, rows) => {
    if (err) {
      return res.status(500).json({ error: 'Failed to retrieve beneficiaries.' });
    }

    res.status(200).json({
      success: true,
      beneficiaries: rows || []
    });
  });
};

/**
 * GET /api/user/vulnerable
 * Demonstration endpoint - DOES NOT validate JWT token (Intentionally Vulnerable / Training Only)
 */
exports.getVulnerableUser = (req, res) => {
  res.status(200).json({
    warning: 'INTENTIONALLY VULNERABLE DEMONSTRATION ENDPOINT (TRAINING ONLY)',
    user: {
      id: 2,
      username: 'john.doe',
      role: 'customer',
      fullname: 'John Doe',
      email: 'john.doe@novatrust.com',
      account_no: '1002938475',
      balance: 12450.75
    }
  });
};

/**
 * GET /api/user/secure
 * Protected demonstration endpoint - Requires valid JWT token
 */
exports.getSecureUser = (req, res) => {
  res.status(200).json({
    user: {
      id: req.user.id,
      username: req.user.username,
      role: req.user.role || 'customer'
    }
  });
};
