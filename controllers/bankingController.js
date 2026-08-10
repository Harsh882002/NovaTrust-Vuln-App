const db = require('../database/db');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

// Render secure customer dashboard
exports.getDashboard = (req, res) => {
  const user = req.session.user;

  // Retrieve transactions for John
  db.all('SELECT * FROM transactions WHERE user_id = ? ORDER BY date DESC LIMIT 5', [user.id], (err, txs) => {
    // Get notifications
    db.all('SELECT * FROM notifications WHERE user_id = ? ORDER BY date DESC', [user.id], (notifErr, notifications) => {
      // Refresh user details to get correct balance
      db.get('SELECT * FROM users WHERE id = ?', [user.id], (usrErr, refreshedUser) => {
        req.session.user = refreshedUser; // Sync session
        res.render('authenticated/dashboard', {
          user: refreshedUser,
          transactions: txs || [],
          notifications: notifications || []
        });
      });
    });
  });
};

// Render account summary
exports.getAccountSummary = (req, res) => {
  const user = req.session.user;
  db.get('SELECT * FROM users WHERE id = ?', [user.id], (err, refreshedUser) => {
    res.render('authenticated/account-summary', { user: refreshedUser });
  });
};

// Transfer Money GET
exports.getTransfer = (req, res) => {
  const user = req.session.user;
  db.all('SELECT * FROM beneficiaries WHERE user_id = ?', [user.id], (err, beneficiaries) => {
    res.render('authenticated/transfer', { 
      user, 
      beneficiaries: beneficiaries || [], 
      success: req.query.success || null,
      error: req.query.error || null
    });
  });
};

// Transfer Money POST
exports.postTransfer = (req, res) => {
  const user = req.session.user;
  const { beneficiary_id, amount, description } = req.body;
  const transferAmount = parseFloat(amount);

  if (isNaN(transferAmount) || transferAmount <= 0) {
    return res.redirect('/transfer?error=Invalid+transfer+amount.');
  }

  // Refresh user balance first
  db.get('SELECT balance, account_no FROM users WHERE id = ?', [user.id], (err, sender) => {
    if (sender.balance < transferAmount) {
      return res.redirect('/transfer?error=Insufficient+account+funds.');
    }

    db.get('SELECT * FROM beneficiaries WHERE id = ?', [beneficiary_id], (benErr, beneficiary) => {
      if (!beneficiary) {
        return res.redirect('/transfer?error=Selected+beneficiary+not+found.');
      }

      const newSenderBalance = sender.balance - transferAmount;
      const txDate = new Date().toISOString().slice(0, 19).replace('T', ' ');

      db.serialize(() => {
        // Deduct balance
        db.run('UPDATE users SET balance = ? WHERE id = ?', [newSenderBalance, user.id]);
        
        // Log transaction
        db.run(`INSERT INTO transactions (user_id, date, description, type, amount, balance_after) 
          VALUES (?, ?, ?, 'Debit', ?, ?)`, 
          [user.id, txDate, `${description || 'Transfer'} to ${beneficiary.name}`, transferAmount, newSenderBalance]);

        // Add success notification
        db.run(`INSERT INTO notifications (user_id, date, message, is_read) 
          VALUES (?, ?, ?, 0)`, 
          [user.id, txDate, `Transfer of $${transferAmount.toFixed(2)} to ${beneficiary.name} completed successfully.`]);

        // Trigger redirect callback
        res.redirect(`/transfer?success=Successfully+transferred+$${transferAmount.toFixed(2)}+to+${beneficiary.name}.`);
      });
    });
  });
};

// Beneficiaries GET
exports.getBeneficiaries = (req, res) => {
  const user = req.session.user;
  db.all('SELECT * FROM beneficiaries WHERE user_id = ?', [user.id], (err, beneficiaries) => {
    res.render('authenticated/beneficiaries', { user, beneficiaries: beneficiaries || [], error: null });
  });
};

// Beneficiaries POST
exports.postBeneficiaries = (req, res) => {
  const user = req.session.user;
  const { name, account_no, bank_name } = req.body;

  if (!name || !account_no || !bank_name) {
    return res.redirect('/beneficiaries');
  }

  db.run('INSERT INTO beneficiaries (user_id, name, account_no, bank_name) VALUES (?, ?, ?, ?)',
    [user.id, name, account_no, bank_name], (err) => {
      res.redirect('/beneficiaries');
  });
};

// Transaction History / Statements GET
exports.getStatements = (req, res) => {
  const user = req.session.user;
  const search = req.query.search || '';

  let query = 'SELECT * FROM transactions WHERE user_id = ?';
  const params = [user.id];

  if (search) {
    query += ' AND description LIKE ?';
    params.push(`%${search}%`);
  }

  query += ' ORDER BY date DESC';

  db.all(query, params, (err, txs) => {
    res.render('authenticated/statements', { user, transactions: txs || [], search });
  });
};

// Profile Settings GET - VULNERABILITY: Web Cache Poisoning
exports.getProfile = (req, res) => {
  const user = req.session.user;

  // VULNERABILITY:
  // Reflect the Host/X-Forwarded-Host header directly inside EJS model variables
  // If a frontend CDN or caching layer caches this response, subsequent visitors get poisoned.
  const hostHeaderVal = req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000';

  db.get('SELECT * FROM users WHERE id = ?', [user.id], (err, refreshedUser) => {
    res.render('authenticated/profile', { 
      user: refreshedUser, 
      hostHeaderVal: hostHeaderVal, 
      success: req.query.success || null,
      error: req.query.error || null
    });
  });
};

// Profile Update POST
exports.postProfile = (req, res) => {
  const user = req.session.user;
  const { fullname, email } = req.body;

  db.run('UPDATE users SET fullname = ?, email = ? WHERE id = ?', [fullname, email, user.id], (err) => {
    if (err) {
      return res.redirect('/profile?error=Failed+to+update+profile.');
    }
    res.redirect('/profile?success=Profile+updated+successfully.');
  });
};

/**
 * Secure Avatar Upload Controller
 * Implements strict defense-in-depth:
 * 1. Checks file extension against an allowlist (.jpg, .jpeg, .png, .gif)
 * 2. Checks MIME type header
 * 3. Inspects binary magic byte headers (JPEG: FFD8FF, PNG: 89504E47, GIF: 47494638)
 * 4. Generates a random UUID filename to prevent overwrites / directory traversal
 * 5. Restricts file size (2MB max)
 */
exports.postAvatarUpload = (req, res) => {
  const user = req.session.user;

  if (!req.file) {
    return res.redirect('/profile?error=Please+select+an+image+file+to+upload.');
  }

  const fileBuffer = req.file.buffer;
  const rawOriginalName = req.file.originalname || '';

  // 1. Explicit Null-Byte Injection Detection (\0, %00, \x00)
  if (rawOriginalName.includes('\0') || rawOriginalName.includes('%00') || rawOriginalName.includes('\\x00')) {
    console.warn(`[SECURITY AUDIT ALERT] Null-byte extension injection attack blocked! Filename: "${rawOriginalName}" | User ID: ${user.id}`);
    return res.redirect('/profile?error=Security+Violation:+Null-byte+filename+truncation+attempt+detected.');
  }

  // 2. Whitespace Trimming & Trailing Dot Sanitization
  // Strips leading/trailing spaces, non-printable whitespace, and trailing dots (e.g., "shell.php  ", "image.png...")
  const cleanedFilename = rawOriginalName.replace(/[\s\.\t\r\n]+$/, '').trim();
  const sanitizedBasename = path.basename(cleanedFilename);

  // 3. Multiple Dots & Double Extension Inspection
  // Blocks filenames with multiple dots containing hidden executable parts (e.g. "shell.php.png", "script.asp..jpg")
  const dotParts = sanitizedBasename.split('.').filter(Boolean);
  if (dotParts.length > 2) {
    const dangerousSubExtensions = ['php', 'php3', 'php5', 'phtml', 'jsp', 'jspx', 'asp', 'aspx', 'exe', 'sh', 'cgi', 'svg', 'pl'];
    const hasDangerousPart = dotParts.slice(0, -1).some(part => dangerousSubExtensions.includes(part.toLowerCase()));
    if (hasDangerousPart) {
      console.warn(`[SECURITY AUDIT ALERT] Multiple dot / double extension attack blocked! Filename: "${rawOriginalName}" | User ID: ${user.id}`);
      return res.redirect('/profile?error=Security+Violation:+Multiple+dots+or+double+extension+detected.');
    }
  }

  // 4. Case-Insensitive Extension Normalization & Allowlist Check
  const ext = path.extname(sanitizedBasename).toLowerCase();
  const allowedExtensions = ['.jpg', '.jpeg', '.png', '.gif', '.svg'];

  if (!allowedExtensions.includes(ext)) {
    return res.redirect('/profile?error=Invalid+file+extension.+Only+JPEG,+PNG,+GIF,+and+SVG+images+are+allowed.');
  }

  // 5. MIME Type Check
  const allowedMimeTypes = ['image/jpeg', 'image/png', 'image/gif', 'image/svg+xml'];
  if (!allowedMimeTypes.includes(req.file.mimetype)) {
    return res.redirect('/profile?error=Invalid+file+type.+Uploaded+file+must+be+a+valid+image.');
  }

  let finalBufferToSave = fileBuffer;

  // 6. Format-Specific Security Validation Pipeline
  if (ext === '.svg' || req.file.mimetype === 'image/svg+xml') {
    // SECURE SVG SANITIZATION ENGINE (Prevents SVG XSS & XXE)
    const svgStr = fileBuffer.toString('utf-8');

    // a. XXE Protection (Reject DOCTYPE & ENTITY declarations)
    if (/<!DOCTYPE/i.test(svgStr) || /<!ENTITY/i.test(svgStr)) {
      console.warn(`[SECURITY AUDIT ALERT] XXE attack attempt blocked in SVG upload! User ID: ${user.id}`);
      return res.redirect('/profile?error=Security+Violation:+XXE+or+ENTITY+declarations+are+prohibited+in+SVG+uploads.');
    }

    // b. Script Tag Protection (Reject <script> elements)
    if (/<script/i.test(svgStr)) {
      console.warn(`[SECURITY AUDIT ALERT] SVG XSS script tag attempt blocked! User ID: ${user.id}`);
      return res.redirect('/profile?error=Security+Violation:+Executable+script+tags+are+prohibited+in+SVG+uploads.');
    }

    // c. Inline Event Handler Protection (Reject onload=, onerror=, onclick=, etc.)
    if (/on[a-z]+\s*=/i.test(svgStr)) {
      console.warn(`[SECURITY AUDIT ALERT] SVG XSS event handler attempt blocked! User ID: ${user.id}`);
      return res.redirect('/profile?error=Security+Violation:+Inline+JavaScript+event+handlers+are+prohibited+in+SVG+uploads.');
    }

    // d. JavaScript URI & foreignObject Protection
    if (/javascript\s*:/i.test(svgStr) || /<foreignObject/i.test(svgStr)) {
      console.warn(`[SECURITY AUDIT ALERT] SVG XSS URI or foreignObject attempt blocked! User ID: ${user.id}`);
      return res.redirect('/profile?error=Security+Violation:+JavaScript+URIs+and+foreignObject+elements+are+prohibited.');
    }

    // e. Verify SVG root element presence
    if (!/<svg[\s>]/i.test(svgStr)) {
      return res.redirect('/profile?error=Invalid+SVG+format:+Missing+valid+root+<svg>+element.');
    }

    finalBufferToSave = Buffer.from(svgStr, 'utf-8');

  } else {
    // RASTER IMAGE MAGIC BYTE INSPECTION (JPEG, PNG, GIF)
    if (fileBuffer.length < 4) {
      return res.redirect('/profile?error=Invalid+image+file+format.');
    }

    const magicHex = fileBuffer.slice(0, 4).toString('hex').toUpperCase();
    const isJpeg = magicHex.startsWith('FFD8FF');
    const isPng = magicHex.startsWith('89504E47');
    const isGif = magicHex.startsWith('47494638');

    if (!isJpeg && !isPng && !isGif) {
      return res.redirect('/profile?error=Security+Validation+Failed:+File+header+signature+does+not+match+valid+image+magic+bytes.');
    }

    // Full Content Inspection for Embedded Code in Raster Images
    const fileContentStr = fileBuffer.toString('utf-8', 0, Math.min(fileBuffer.length, 1024 * 50)).toLowerCase();
    const dangerousSignatures = ['<?php', '<?=', '<script', '<%', 'language="php"', 'cmd.exe', '/bin/sh', '/bin/bash'];
    if (dangerousSignatures.some(sig => fileContentStr.includes(sig))) {
      console.warn(`[SECURITY AUDIT ALERT] Malicious executable payload detected in image upload! User ID: ${user.id}`);
      return res.redirect('/profile?error=Security+Validation+Failed:+File+contains+suspicious+embedded+script+content.');
    }
  }

  // 4. Safe Storage with UUID Filename
  const uploadsDir = path.join(__dirname, '..', 'public', 'uploads', 'avatars');
  if (!fs.existsSync(uploadsDir)) {
    fs.mkdirSync(uploadsDir, { recursive: true });
  }

  const safeFilename = `${crypto.randomUUID()}${ext}`;
  const targetPath = path.join(uploadsDir, safeFilename);

  fs.writeFile(targetPath, fileBuffer, (err) => {
    if (err) {
      console.error('[SECURITY LOG] Avatar write error:', err.message);
      return res.redirect('/profile?error=Failed+to+save+avatar.');
    }

    const avatarUrl = `/uploads/avatars/${safeFilename}`;

    // Update database user record
    db.run('UPDATE users SET avatar = ? WHERE id = ?', [avatarUrl, user.id], (dbErr) => {
      if (dbErr) {
        return res.redirect('/profile?error=Failed+to+update+avatar+database+record.');
      }
      req.session.user.avatar = avatarUrl;
      res.redirect('/profile?success=Avatar+updated+successfully.');
    });
  });
};

// Support GET
exports.getSupport = (req, res) => {
  res.render('authenticated/support', { user: req.session.user, success: null });
};

// Support POST
exports.postSupport = (req, res) => {
  res.render('authenticated/support', { user: req.session.user, success: 'Thank you for your feedback! A bank executive will resolve your ticket shortly.' });
};

// VULNERABILITY: Race Condition (Redeem Voucher/Coupons)
// Increment user balance by $50 for discount coupons. No database locking.
exports.postRedeemCoupon = (req, res) => {
  const user = req.session.user;
  const { code } = req.body;

  if (!code || code !== 'SAVE50') {
    return res.status(400).json({ error: 'Invalid coupon/promo code.' });
  }

  // Check coupon state in database
  db.get('SELECT balance FROM coupons WHERE code = ?', [code], (err, coupon) => {
    if (err || !coupon) {
      return res.status(500).json({ error: 'System database error.' });
    }

    if (coupon.balance > 0) {
      // VULNERABILITY:
      // Artificial delay (100ms) to allow parallel threads to run concurrently
      // and read coupon.balance as 1 before updating it.
      setTimeout(() => {
        const newCouponBalance = coupon.balance - 1;
        
        // Decrement coupon balance
        db.run('UPDATE coupons SET balance = ? WHERE code = ?', [newCouponBalance, code], (updateErr) => {
          if (updateErr) {
            return res.status(500).json({ error: 'Coupon write failure.' });
          }

          // Credit customer balance with $50.00
          db.get('SELECT balance FROM users WHERE id = ?', [user.id], (usrErr, row) => {
            const newCustomerBalance = row.balance + 50.00;
            const txDate = new Date().toISOString().slice(0, 19).replace('T', ' ');

            db.run('UPDATE users SET balance = ? WHERE id = ?', [newCustomerBalance, user.id], () => {
              // Log transaction
              db.run(`INSERT INTO transactions (user_id, date, description, type, amount, balance_after) 
                VALUES (?, ?, ?, 'Credit', 50.00, ?)`, 
                [user.id, txDate, `Coupon Redemption: ${code}`, newCustomerBalance]);

              return res.json({ 
                success: true, 
                message: `Promo Applied! Successfully credited $50.00 to your account.`,
                remainingCouponBalance: newCouponBalance
              });
            });
          });
        });
      }, 100); // Exploitable race condition window
    } else {
      return res.status(400).json({ error: 'This promo code has already been redeemed.' });
    }
  });
};
