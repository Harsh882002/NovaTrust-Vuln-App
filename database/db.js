const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const fs = require('fs');

const dbPath = path.join(__dirname, '..', 'novatrust.sqlite');

// Initialize database connection
const db = new sqlite3.Database(dbPath, (err) => {
  if (err) {
    console.error('Error connecting to SQLite database:', err.message);
  } else {
    console.log('Connected to NovaTrust SQLite database.');
    initializeDatabase();
  }
});

function initializeDatabase() {
  db.serialize(() => {
    // 1. Create Users Table
    db.run(`CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE,
      password TEXT,
      email TEXT,
      fullname TEXT,
      account_no TEXT UNIQUE,
      balance REAL,
      card_no TEXT,
      card_expiry TEXT,
      card_cvv TEXT,
      card_pin TEXT,
      avatar TEXT
    )`);

    // Ensure avatar column exists if upgrading database
    db.run("ALTER TABLE users ADD COLUMN avatar TEXT", (err) => {
      // Column already exists or table created with it
    });

    // 2. Create Transactions Table
    db.run(`CREATE TABLE IF NOT EXISTS transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      date TEXT,
      description TEXT,
      type TEXT, -- Credit / Debit
      amount REAL,
      balance_after REAL,
      FOREIGN KEY(user_id) REFERENCES users(id)
    )`);

    // 3. Create Beneficiaries Table
    db.run(`CREATE TABLE IF NOT EXISTS beneficiaries (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      name TEXT,
      account_no TEXT,
      bank_name TEXT,
      FOREIGN KEY(user_id) REFERENCES users(id)
    )`);

    // 4. Create Notifications Table
    db.run(`CREATE TABLE IF NOT EXISTS notifications (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      date TEXT,
      message TEXT,
      is_read INTEGER DEFAULT 0,
      FOREIGN KEY(user_id) REFERENCES users(id)
    )`);

    // 5. Create Coupons Table (for Race Condition Demo)
    db.run(`CREATE TABLE IF NOT EXISTS coupons (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      code TEXT UNIQUE,
      balance INTEGER
    )`);

    // 6. Create Settings Table
    db.run(`CREATE TABLE IF NOT EXISTS settings (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      key TEXT UNIQUE,
      value TEXT
    )`);

    // 7. Create Logs Table (to verify EAR)
    db.run(`CREATE TABLE IF NOT EXISTS logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
      message TEXT
    )`);

    // 8. Create OTP Sessions Table (for Mobile OTP Security Training)
    db.run(`CREATE TABLE IF NOT EXISTS otp_sessions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      mobile TEXT,
      otp TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      expires_at DATETIME,
      is_verified INTEGER DEFAULT 0
    )`);

    // 9. Create Email OTP Sessions Table
    db.run(`CREATE TABLE IF NOT EXISTS email_otp_sessions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT,
      otp TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      expires_at DATETIME,
      is_verified INTEGER DEFAULT 0
    )`);

    // --- Seeding Data ---

    // Seed Admin User (admin / admin123)
    db.run(`INSERT OR IGNORE INTO users (id, username, password, email, fullname, account_no, balance, card_no, card_expiry, card_cvv, card_pin) VALUES 
      (1, 'admin', 'admin123', 'admin@novatrust.com', 'System Administrator', '0000000000', 0.00, '0000 0000 0000 0000', '00/00', '000', '0000')`);

    // Seed John User (john / password123)
    // Starting balance will be computed based on transactions to end at 12450.75
    db.run(`INSERT OR IGNORE INTO users (id, username, password, email, fullname, account_no, balance, card_no, card_expiry, card_cvv, card_pin) VALUES 
      (2, 'john', 'password123', 'john.doe@novatrust.com', 'John Doe', '1002938475', 12450.75, '4532 9812 3456 7890', '12/28', '432', '1987')`, function() {
        
        // Seed Beneficiaries for John
        db.run(`INSERT OR IGNORE INTO beneficiaries (id, user_id, name, account_no, bank_name) VALUES 
          (1, 2, 'Alice Smith', '1002938481', 'Chase Bank'),
          (2, 2, 'Bob Johnson', '2004561239', 'Bank of America'),
          (3, 2, 'Charlie Brown', '3009876543', 'Wells Fargo')`);

        // Seed Coupons
        db.run(`INSERT OR IGNORE INTO coupons (id, code, balance) VALUES 
          (1, 'SAVE50', 1)`);

        // Seed Settings
        db.run(`INSERT OR IGNORE INTO settings (id, key, value) VALUES 
          (1, 'last_reset_link', 'No reset requests received')`);

        // Seed Notifications for John
        db.run(`INSERT OR IGNORE INTO notifications (id, user_id, date, message, is_read) VALUES 
          (1, 2, '2026-07-25 10:15', 'Welcome to NovaTrust Online Banking! Keep your credentials safe.', 0),
          (2, 2, '2026-07-26 14:22', 'Your monthly account statement for June is now available.', 0),
          (3, 2, '2026-07-28 09:05', 'Security alert: Password changed successfully.', 1)`);

        // Check if transactions are already seeded
        db.get('SELECT COUNT(*) as count FROM transactions WHERE user_id = 2', (txErr, row) => {
          if (row && row.count === 0) {
            // Seed 30 transactions for John.
            // We want the final balance to end at 12450.75.
            // Let's create transactions and calculate balances backwards or forwards.
            // We will define a list of transactions with amounts and types and insert them.
            // Let's do it chronologically, updating John's balance at the end.
            const initialBalance = 10000.00;
            const txs = [
              { date: '2026-06-28 09:00', desc: 'Opening Balance Transfer', type: 'Credit', amount: 10000.00 },
              { date: '2026-06-29 11:30', desc: 'Starbucks Coffee', type: 'Debit', amount: 5.50 },
              { date: '2026-06-30 18:45', desc: 'Amazon Grocery Order', type: 'Debit', amount: 62.40 },
              { date: '2026-07-01 08:00', desc: 'Monthly Salary Credit', type: 'Credit', amount: 5000.00 },
              { date: '2026-07-01 10:15', desc: 'Rent Payment Auto-Debit', type: 'Debit', amount: 1200.00 },
              { date: '2026-07-02 14:00', desc: 'ATM Cash Withdrawal', type: 'Debit', amount: 200.00 },
              { date: '2026-07-03 19:30', desc: 'Netflix Subscription', type: 'Debit', amount: 15.49 },
              { date: '2026-07-04 12:20', desc: 'Whole Foods Market', type: 'Debit', amount: 84.30 },
              { date: '2026-07-05 15:40', desc: 'Uber Ride', type: 'Debit', amount: 18.25 },
              { date: '2026-07-06 09:10', desc: 'Gas Station Fuel', type: 'Debit', amount: 45.00 },
              { date: '2026-07-07 20:00', desc: 'Olive Garden Dinner', type: 'Debit', amount: 56.80 },
              { date: '2026-07-09 11:15', desc: 'Spotify Premium', type: 'Debit', amount: 9.99 },
              { date: '2026-07-10 14:30', desc: 'Transfer to Alice Smith', type: 'Debit', amount: 150.00 },
              { date: '2026-07-11 16:50', desc: 'Target Store Purchase', type: 'Debit', amount: 112.50 },
              { date: '2026-07-12 18:22', desc: 'Apple Services Bill', type: 'Debit', amount: 14.99 },
              { date: '2026-07-14 09:30', desc: 'Refund from Amazon', type: 'Credit', amount: 32.40 },
              { date: '2026-07-15 13:10', desc: 'Gym Membership Auto-Debit', type: 'Debit', amount: 45.00 },
              { date: '2026-07-16 10:00', desc: 'ATM Cash Withdrawal', type: 'Debit', amount: 100.00 },
              { date: '2026-07-17 19:40', desc: 'UberEats Delivery', type: 'Debit', amount: 36.50 },
              { date: '2026-07-18 12:00', desc: 'Chevron Fuel', type: 'Debit', amount: 48.00 },
              { date: '2026-07-20 14:15', desc: 'Interest Credit - Savings', type: 'Credit', amount: 24.50 },
              { date: '2026-07-21 16:30', desc: 'Steam Games Store', type: 'Debit', amount: 59.99 },
              { date: '2026-07-22 18:00', desc: 'Costco Wholesale', type: 'Debit', amount: 245.50 },
              { date: '2026-07-23 09:00', desc: 'Electricity Bill Payment', type: 'Debit', amount: 88.40 },
              { date: '2026-07-24 11:45', desc: 'Starbucks Coffee', type: 'Debit', amount: 6.25 },
              { date: '2026-07-25 15:30', desc: 'Transfer from Bob Johnson', type: 'Credit', amount: 300.00 },
              { date: '2026-07-26 19:15', desc: 'Sushi Bar Dinner', type: 'Debit', amount: 72.30 },
              { date: '2026-07-27 10:20', desc: 'Mobile Phone Bill', type: 'Debit', amount: 65.00 },
              { date: '2026-07-28 13:40', desc: 'Pharmacy Shop', type: 'Debit', amount: 24.85 },
              { date: '2026-07-28 15:55', desc: 'Home Depot Supplies', type: 'Debit', amount: 135.50 }
            ];

            let runningBalance = 0;
            const stmt = db.prepare('INSERT INTO transactions (user_id, date, description, type, amount, balance_after) VALUES (?, ?, ?, ?, ?, ?)');
            
            txs.forEach((tx) => {
              if (tx.type === 'Credit') {
                runningBalance += tx.amount;
              } else {
                runningBalance -= tx.amount;
              }
              stmt.run(2, tx.date, tx.desc, tx.type, tx.amount, runningBalance);
            });
            stmt.finalize();

            // Update user balance to match final running balance
            db.run('UPDATE users SET balance = ? WHERE id = 2', [runningBalance], () => {
              console.log(`Transactions seeded. Final computed balance for user 'john': $${runningBalance.toFixed(2)}`);
            });
          }
        });
    });
    console.log('Database schema successfully initialized.');
  });
}

module.exports = db;
