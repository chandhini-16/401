const express = require('express');
const path = require('path');
const expressLayouts = require('express-ejs-layouts');
const session = require('express-session');
const bcrypt = require('bcrypt');
const sqlite3 = require('sqlite3').verbose();

const app = express();
const dbFile = path.join(__dirname, 'users.db');
const db = new sqlite3.Database(dbFile);

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.static(path.join(__dirname, 'public')));
app.use(expressLayouts);
app.set('layout', 'layout');
app.use(express.urlencoded({ extended: false }));
app.use(session({
  secret: 'supersecretkey',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 1000 * 60 * 60 }
}));

const initializeDb = () => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
};

app.use((req, res, next) => {
  res.locals.user = req.session.user;
  next();
});

app.get('/', (req, res) => {
  res.redirect('/signin');
});

app.get('/signup', (req, res) => {
  res.render('signup', { error: null, form: {} });
});

app.post('/signup', async (req, res) => {
  const { name, email, password, confirmPassword } = req.body;
  const form = { name, email };

  if (!name || !email || !password || !confirmPassword) {
    return res.render('signup', { error: 'All fields are required.', form });
  }

  if (password !== confirmPassword) {
    return res.render('signup', { error: 'Passwords do not match.', form });
  }

  const emailLower = email.trim().toLowerCase();

  db.get('SELECT id FROM users WHERE email = ?', [emailLower], async (err, row) => {
    if (err) {
      return res.render('signup', { error: 'Database error.', form });
    }
    if (row) {
      return res.render('signup', { error: 'Email already exists.', form });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    db.run(
      'INSERT INTO users (name, email, password) VALUES (?, ?, ?)',
      [name.trim(), emailLower, hashedPassword],
      function (insertErr) {
        if (insertErr) {
          return res.render('signup', { error: 'Could not create account.', form });
        }

        req.session.user = { id: this.lastID, name: name.trim(), email: emailLower };
        res.redirect('/dashboard');
      }
    );
  });
});

app.get('/signin', (req, res) => {
  res.render('signin', { error: null, form: {} });
});

app.post('/signin', (req, res) => {
  const { email, password } = req.body;
  const form = { email };

  if (!email || !password) {
    return res.render('signin', { error: 'Email and password are required.', form });
  }

  const emailLower = email.trim().toLowerCase();

  db.get('SELECT id, name, email, password FROM users WHERE email = ?', [emailLower], async (err, user) => {
    if (err) {
      return res.render('signin', { error: 'Database error.', form });
    }
    if (!user) {
      return res.render('signin', { error: 'Invalid email or password.', form });
    }

    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      return res.render('signin', { error: 'Invalid email or password.', form });
    }

    req.session.user = { id: user.id, name: user.name, email: user.email };
    res.redirect('/dashboard');
  });
});

app.get('/dashboard', (req, res) => {
  if (!req.session.user) {
    return res.redirect('/signin');
  }
  res.render('dashboard', { user: req.session.user });
});

app.post('/logout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/signin');
  });
});

initializeDb();

const preferredPort = Number.parseInt(process.env.PORT, 10) || 3000;
const maxPort = preferredPort + 10;

function startApp(port) {
  const server = app.listen(port, () => {
    console.log(`Server running on http://localhost:${port}`);
  });

  server.on('error', (err) => {
    if (err.code === 'EADDRINUSE') {
      if (port < maxPort) {
        console.warn(`Port ${port} is already in use, trying port ${port + 1}...`);
        startApp(port + 1);
        return;
      }
      console.error(`Ports ${preferredPort}-${maxPort} are all in use. Set a different PORT environment variable.`);
      process.exit(1);
    }
    throw err;
  });
}

startApp(preferredPort);
