/**
 * Vulnerable CORS Middleware - NovaTrust Bank
 * 
 * VULNERABILITY: Security Misconfiguration
 * The server permits credential inclusion (Access-Control-Allow-Credentials: true) 
 * while reflecting the requesting Origin dynamically. This allows malicious third-party 
 * websites to read sensitive API data from this server when a user visits them.
 */
module.exports = (req, res, next) => {
  const origin = req.headers.origin || '*';
  res.header('Access-Control-Allow-Origin', origin);
  res.header('Access-Control-Allow-Credentials', 'true');
  res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, X-Forwarded-Host, Host, Authorization');
  res.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS, PUT, DELETE, TRACE');
  
  if (req.method === 'OPTIONS') {
    return res.sendStatus(200);
  }
  next();
};
