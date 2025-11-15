// -----------------------
// IMPORT MODULES
// -----------------------
const fs = require('fs'); // Read SSL certificate files
const path = require('path'); // Work with file paths
const https = require('https'); // Create HTTPS server
const express = require('express'); // Web framework
const helmet = require('helmet'); // Security headers
const passport = require('passport'); // Authentication
const { Strategy } = require('passport-google-oauth20'); // Google OAuth strategy
const cookieSession = require('cookie-session'); // Cookie-based sessions

require('dotenv').config(); // Load environment variables

// -----------------------
// CONFIGURATION
// -----------------------
const PORT = process.env.PORT || 3000; // Server port with fallback

const config = {
  CLIENT_ID: process.env.GOOGLE_CLIENT_ID, // Google OAuth Client ID
  CLIENT_SECRET: process.env.GOOGLE_CLIENT_SECRET, // Google OAuth Secret
  COOKIE_KEY_1: process.env.COOKIE_KEY_1, // Session encryption key 1
  COOKIE_KEY_2: process.env.COOKIE_KEY_2, // Session encryption key 2
};

// -----------------------
// GOOGLE OAUTH SETUP
// -----------------------
const AUTH_OPTIONS = {
  callbackURL: '/auth/google/callback', // Where Google redirects after login
  clientID: config.CLIENT_ID,
  clientSecret: config.CLIENT_SECRET,
};

// Runs after Google authenticates user
function verifyCallback(accessToken, refreshToken, profile, done) {
  console.log('Google profile', profile);
  done(null, profile); // Pass entire profile to serializeUser
}

passport.use(new Strategy(AUTH_OPTIONS, verifyCallback));

// Store only id and displayName in session cookie (keep cookie small)
passport.serializeUser((user, done) => {
  done(null, { id: user.id, displayName: user.displayName });
});

// Retrieve user data from session cookie
passport.deserializeUser((obj, done) => {
  done(null, obj); // obj contains {id, displayName}
});

// -----------------------
// EXPRESS APP SETUP
// -----------------------
const app = express();

// Add security headers (disable some for Google OAuth to work)
app.use(helmet({
  contentSecurityPolicy: false, // Allow Google scripts
  crossOriginEmbedderPolicy: false, // Allow Google resources
}));

// Serve static files from 'public' folder
app.use(express.static(path.join(__dirname, 'public')));

// -----------------------
// SESSION SETUP
// -----------------------
// Cookie-based sessions (encrypted)
app.use(cookieSession({
  name: 'session',
  maxAge: 24 * 60 * 60 * 1000, // 24 hours
  keys: [config.COOKIE_KEY_1, config.COOKIE_KEY_2],
}));

// Fix cookie-session compatibility with Passport
app.use((req, res, next) => {
  if (req.session && !req.session.regenerate) {
    req.session.regenerate = (cb) => cb();
  }
  if (req.session && !req.session.save) {
    req.session.save = (cb) => cb();
  }
  next();
});

// -----------------------
// INITIALIZE PASSPORT
// -----------------------
app.use(passport.initialize());
app.use(passport.session()); // Enable req.user

// -----------------------
// MIDDLEWARE
// -----------------------
// Protect routes - check if user is logged in
function checkLoggedIn(req, res, next) {
  // Log user info: {id, displayName} if logged in, undefined if not
  if (req.user) {
    console.log('Logged in user:', req.user);
  } else {
    console.log('User status: Not logged in (undefined)');
  }
  
  const isLoggedIn = req.isAuthenticated() && req.user;
  if (!isLoggedIn) {
    return res.status(401).json({ error: 'You must log in!' });
  }
  next();
}

// -----------------------
// AUTH ROUTES
// -----------------------
// Start Google login
app.get('/auth/google',
  passport.authenticate('google', {
    scope: ['email', 'profile'], // Request email and profile
  }));

// Google callback after login
app.get('/auth/google/callback',
  passport.authenticate('google', {
    failureRedirect: '/failure',
    successRedirect: '/',
    session: true,
  })
);

// Logout - destroy session
app.get('/auth/logout', (req, res, next) => {
  req.logout((err) => {
    if (err) return next(err);
    res.redirect('/');
  });
});

// -----------------------
// APP ROUTES
// -----------------------
// Protected route (login required)
app.get('/secret', checkLoggedIn, (req, res) => {
  return res.send('Your personal secret value is 42!');
});

// Login failure page
app.get('/failure', (req, res) => {
  return res.send('Failed to log in!');
});

// Homepage
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// -----------------------
// START HTTPS SERVER
// -----------------------

// Create HTTPS server (Google OAuth requires HTTPS, not HTTP)
// Reads SSL certificate and private key from local files
https.createServer({
  key: fs.readFileSync('key.pem'), // Private key file
  cert: fs.readFileSync('cert.pem'), // Certificate file
}, app).listen(PORT, () => {
  // Server is now running - log the URLs
  console.log(`🚀 HTTPS Server running at https://localhost:${PORT}`);
  console.log(`🔗 Google Login: https://localhost:${PORT}/auth/google`);
});

// -----------------------
// HOW IT WORKS (FLOW):
// -----------------------
// 1. User visits /auth/google
// 2. Passport redirects user to Google's login page
// 3. User logs in with Google and approves permissions
// 4. Google redirects back to /auth/google/callback with auth code
// 5. Passport exchanges auth code for user profile
// 6. verifyCallback receives profile and passes it to Passport
// 7. serializeUser stores user.id in encrypted session cookie
// 8. User is redirected to homepage (/)
// 9. On future requests, deserializeUser reads user.id from cookie
// 10. Protected routes use checkLoggedIn to verify authentication
// -----------------------