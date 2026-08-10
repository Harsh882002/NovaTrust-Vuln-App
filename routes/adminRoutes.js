const express = require('express');
const router = express.Router();
const adminController = require('../controllers/adminController');

// Admin panel paths. Note that these controllers handle virtual host headers verification.
router.get('/admin', adminController.getAdmin);
router.get('/admin/customers', adminController.getCustomers);
router.get('/admin/transactions', adminController.getTransactions);
router.get('/admin/components', adminController.getComponents);

module.exports = router;
