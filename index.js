
require("dotenv").config();

const express = require("express");
const multer = require("multer");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const crypto = require("crypto");
const fs = require("fs");

const app = express();
const PORT = process.env.PORT || 3000;

if (!process.env.ADMIN_PASSWORD_HASH || !process.env.JWT_SECRET) {
  throw new Error("Missing security settings in .env");
}

if (process.env.JWT_SECRET.length < 32) {
  throw new Error("JWT_SECRET is too short");
}

const uploadDir = path.join(__dirname, "public", "uploads");
fs.mkdirSync(uploadDir, { recursive: true });

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: true,
  legacyHeaders: false
});

function ownerOnly(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : "";

  if (!token) {
    return res.status(401).json({ error: "Login required" });
  }

  try {
    req.owner = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "Session expired. Login again." });
  }
}

app.post("/api/login", loginLimiter, async (req, res) => {
  try {
    const password = req.body?.password;

    if (typeof password !== "string" || password.length > 200) {
      return res.status(400).json({ error: "Invalid password" });
    }

    const valid = await bcrypt.compare(
      password,
      process.env.ADMIN_PASSWORD_HASH
    );

    if (!valid) {
      return res.status(401).json({ error: "Wrong password" });
    }

    const token = jwt.sign(
      { role: "owner" },
      process.env.JWT_SECRET,
      { expiresIn: "2h" }
    );

    res.json({ token, message: "Login successful" });
  } catch {
    res.status(500).json({ error: "Login error" });
  }
});

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadDir),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    cb(null, crypto.randomUUID() + ext);
  }
});

const allowedTypes = [
  "image/jpeg", "image/png", "image/webp",
  "image/gif", "video/mp4", "video/webm",
  "video/quicktime"
];

const upload = multer({
  storage,
  limits: {
    fileSize: 100 * 1024 * 1024,
    files: 10
  },
  fileFilter: (req, file, cb) => {
    if (allowedTypes.includes(file.mimetype)) {
      cb(null, true);
    } else {
      cb(new Error("Only supported image and video files are allowed"));
    }
  }
});

app.post(
  "/api/upload",
  ownerOnly,
  upload.array("media", 10),
  (req, res) => {
    res.json({
      message: `${req.files.length} file(s) uploaded successfully`
    });
  }
);

app.get("/api/media", (req, res) => {
  const files = fs.readdirSync(uploadDir);

  res.json(files.map(name => ({
    name,
    url: "/uploads/" + encodeURIComponent(name)
  })));
});

app.use((err, req, res, next) => {
  console.error(err.message);

  if (err instanceof multer.MulterError) {
    return res.status(400).json({
      error: "Upload error: " + err.message
    });
  }

  res.status(400).json({
    error: err.message || "Something went wrong"
  });
});

app.listen(PORT, "127.0.0.1", () => {
  console.log("RADHIKA STUDIO PHULPRASH Server Started");
  console.log(`Open http://127.0.0.1:${PORT}`);
});

0

