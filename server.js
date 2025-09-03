const express = require("express");
const sqlite3 = require("sqlite3").verbose();
const cors = require("cors");
const bcrypt = require("bcryptjs");

const app = express();
const PORT = 5000;

// Middleware
app.use(cors());
app.use(express.json());

// DB connect
const db = new sqlite3.Database("./users.db", (err) => {
  if (err) {
    console.error("SQLite connection error:", err.message);
  } else {
    console.log("✅ Connected to SQLite database.");
  }
});

// Create table
db.run(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL
  )
`);

// Register
app.post("/register", async (req, res) => {
  try {
    const { username, password } = req.body || {};
    if (!username || !password) {
      return res.status(400).json({ error: "Username and password are required" });
    }

    const passwordHash = await bcrypt.hash(password, 10);

    db.run(
      `INSERT INTO users (username, password_hash) VALUES (?, ?)`,
      [username, passwordHash],
      function (err) {
        if (err) {
          if (String(err.message).includes("UNIQUE")) {
            return res.status(409).json({ error: "User already exists" });
          }
          return res.status(500).json({ error: "DB error: " + err.message });
        }
        return res.json({ message: "User registered successfully" });
      }
    );
  } catch (e) {
    return res.status(500).json({ error: "Server error" });
  }
});

// Login
app.post("/login", (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) {
    return res.status(400).json({ error: "Username and password are required" });
  }

  db.get(
    `SELECT id, username, password_hash FROM users WHERE username = ?`,
    [username],
    async (err, row) => {
      if (err) return res.status(500).json({ error: "DB error: " + err.message });
      if (!row) return res.status(401).json({ error: "Invalid credentials" });

      const ok = await bcrypt.compare(password, row.password_hash);
      if (!ok) return res.status(401).json({ error: "Invalid credentials" });

      // Simple success (no JWT/session for now)
      return res.json({ message: "Login successful", user: row.username });
    }
  );
});

app.listen(PORT, () => {
  console.log(`🚀 Backend running at http://localhost:${PORT}`);
});
