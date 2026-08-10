const express = require('express');
const router = express.Router();
const authController = require('../controllers/authController');

// Public Marketing & Information Routes
router.get('/', authController.getHome);
router.get('/about', authController.getAbout);
router.get('/installed-components', authController.getInstalledComponents);
router.get('/scanner-report', authController.getScannerReport);
router.get('/contact', authController.getContact);
router.get('/faq', authController.getFaq);
router.get('/personal-banking', authController.getProducts);
router.get('/business-banking', authController.getProducts);
router.get('/credit-cards', authController.getProducts);
router.get('/loans', authController.getProducts);
router.get('/insurance', authController.getProducts);
router.get('/investments', authController.getProducts);

// Authentication Forms & Actions
router.get('/login', authController.getLogin);
router.post('/login', authController.postLogin);
router.get('/register', authController.getRegister);
router.post('/register', authController.postRegister);
router.get('/forgot-password', authController.getForgotPassword);
router.post('/forgot-password', authController.postForgotPassword);
router.get('/reset-password', authController.getResetPassword);
router.post('/reset-password', authController.postResetPassword);
router.get('/logout', authController.getLogout);

// Mobile OTP Security Demonstration Pages
router.get('/otp', (req, res) => res.redirect('/otp/vulnerable'));
router.get('/otp/vulnerable', (req, res) => {
  res.render('public/otp-demo', { mode: 'vulnerable', error: req.query.error, user: req.session ? req.session.user : null });
});
router.get('/otp/secure', (req, res) => {
  res.render('public/otp-demo', { mode: 'secure', error: req.query.error, user: req.session ? req.session.user : null });
});

module.exports = router;
