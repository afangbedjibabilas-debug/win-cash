
const express = require("express");
const helmet = require("helmet");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const { rateLimit } = require("express-rate-limit");
const path = require("path");
const crypto = require("crypto");
const multer = require("multer");

const installPayments = require("./payments");
const installDeposits = require("./deposits");
const installAdmin = require("./admin");
const installSupport = require("./support");
const installWithdrawals = require("./withdrawals");
const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === "production";

if (!process.env.DATABASE_URL || !process.env.SESSION_SECRET) {
  console.error("Missing DATABASE_URL or SESSION_SECRET.");
  process.exit(1);
}

if (process.env.SESSION_SECRET.length < 32) {
  console.error("SESSION_SECRET must contain at least 32 characters.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSLMODE === "disable"
    ? false
    : { rejectUnauthorized: false }
});

app.disable("x-powered-by");

if (isProduction) {
  app.set("trust proxy", 1);
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));

app.use(session({
  store: new PgSession({
    pool,
    tableName: "user_sessions",
    createTableIfMissing: true
  }),
  name: "wincash.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: isProduction,
    sameSite: "lax",
    maxAge: 1000 * 60 * 60 * 24 * 7
  }
}));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: {
    error: "Trop de tentatives. Réessaie dans quelques minutes."
  }
});

const privateUpload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 5 * 1024 * 1024,
    files: 1
  },
  fileFilter: (req, file, cb) => {
    const allowedTypes = [
      "image/jpeg",
      "image/png",
      "image/webp",
      "application/pdf"
    ];

    if (!allowedTypes.includes(file.mimetype)) {
      return cb(new Error("Format de fichier non accepté."));
    }

    cb(null, true);
  }
});

function cleanText(value, max = 120) {
  return typeof value === "string"
    ? value.trim().slice(0, max)
    : "";
}

function validEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

function hashPassword(password, salt) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, (err, key) => {
      if (err) reject(err);
      else resolve(key.toString("hex"));
    });
  });
}

async function passwordMatches(password, salt, expectedHex) {
  const actual = Buffer.from(
    await hashPassword(password, salt),
    "hex"
  );

  const expected = Buffer.from(expectedHex, "hex");

  return actual.length === expected.length &&
    crypto.timingSafeEqual(actual, expected);
}

function publicUser(row) {
  return {
    id: row.id,
    firstName: row.first_name,
    lastName: row.last_name,
    email: row.email,
    phone: row.phone,
countryCode: row.country_code,
currency: row.currency,
role: row.role,
    createdAt: row.created_at,
    referralCode: row.referral_code,
    activationStatus: row.activation_status,
    activatedAt: row.activated_at
  };
}

function requireAuth(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({
      error: "Connexion requise."
    });
  }

  next();
}
async function requireActive(req, res, next) {
  try {
    const result = await pool.query(
      `SELECT role, activation_status
       FROM users
       WHERE id = $1`,
      [req.session.userId]
    );

    const user = result.rows[0];

    if (!user) {
      return res.status(401).json({
        error: "Compte introuvable. Reconnecte-toi."
      });
    }

    if (user.role === "admin") {
      return next();
    }

    if (user.activation_status !== "active") {
      return res.status(403).json({
        error: user.activation_status === "pending"
          ? "Ton compte est en attente de paiement. Effectue le paiement unique de 3 000 FCFA pour accéder à ton espace."
          : "Ton compte n'est pas actif. Contacte l'administration."
      });
    }

    next();
  } catch (err) {
    console.error("Activation check error:", err.message);

    res.status(500).json({
      error: "Impossible de vérifier l'activation du compte."
    });
  }
}

function getDocumentEncryptionKey() {
  const value = process.env.DOCUMENT_ENCRYPTION_KEY || "";

  if (!/^[0-9a-fA-F]{64}$/.test(value)) {
    throw new Error("DOCUMENT_ENCRYPTION_KEY invalide.");
  }

  return Buffer.from(value, "hex");
}

function encryptDocument(fileBuffer) {
  const iv = crypto.randomBytes(12);

  const cipher = crypto.createCipheriv(
    "aes-256-gcm",
    getDocumentEncryptionKey(),
    iv
  );

  const encryptedData = Buffer.concat([
    cipher.update(fileBuffer),
    cipher.final()
  ]);

  return {
    encryptedData,
    iv,
    authTag: cipher.getAuthTag()
  };
}

/* =========================================
   INITIALISATION DE LA BASE DE DONNÉES
========================================= */

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      first_name VARCHAR(80) NOT NULL,
      last_name VARCHAR(80) NOT NULL,
      email VARCHAR(254) NOT NULL UNIQUE,
      phone VARCHAR(30) NOT NULL,
      password_hash CHAR(128) NOT NULL,
      password_salt CHAR(32) NOT NULL,
      role VARCHAR(20) NOT NULL DEFAULT 'user'
        CHECK (role IN ('user','admin')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS users_created_at_idx
    ON users(created_at DESC);

    CREATE TABLE IF NOT EXISTS admin_audit_logs (
      id BIGSERIAL PRIMARY KEY,
      admin_user_id BIGINT NOT NULL REFERENCES users(id),
      target_user_id BIGINT REFERENCES users(id),
      action VARCHAR(80) NOT NULL,
      details JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS referral_code VARCHAR(30);

    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS country_code VARCHAR(2),
    ADD COLUMN IF NOT EXISTS currency VARCHAR(3);



    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS activation_status VARCHAR(20)
    NOT NULL DEFAULT 'active';

    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS activated_at TIMESTAMPTZ;

    UPDATE users
    SET referral_code = 'WC' || LPAD(id::TEXT, 8, '0')
    WHERE referral_code IS NULL;

    CREATE UNIQUE INDEX IF NOT EXISTS users_referral_code_idx
    ON users(referral_code);

    ALTER TABLE users
    ALTER COLUMN activation_status SET DEFAULT 'pending';

    CREATE TABLE IF NOT EXISTS activation_payments (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL UNIQUE REFERENCES users(id),
      amount BIGINT NOT NULL CHECK (amount = 3000),
      provider_reference VARCHAR(150) UNIQUE,
      status VARCHAR(20) NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      confirmed_at TIMESTAMPTZ
    );

    CREATE TABLE IF NOT EXISTS member_documents (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      document_type VARCHAR(40) NOT NULL,
      original_name VARCHAR(255) NOT NULL,
      mime_type VARCHAR(100) NOT NULL,
      encrypted_data BYTEA NOT NULL,
      encryption_iv BYTEA NOT NULL,
      auth_tag BYTEA NOT NULL,
      status VARCHAR(20) NOT NULL DEFAULT 'pending',
      submitted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      reviewed_at TIMESTAMPTZ,
      reviewed_by BIGINT REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS commissions (
      id BIGSERIAL PRIMARY KEY,
      referrer_id BIGINT NOT NULL REFERENCES users(id),
      referred_user_id BIGINT NOT NULL UNIQUE REFERENCES users(id),
      amount BIGINT NOT NULL DEFAULT 1000 CHECK (amount = 1000),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS withdrawals (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id),
      amount BIGINT NOT NULL CHECK (amount >= 5000),
      mobile_money_number VARCHAR(30) NOT NULL,
      status VARCHAR(20) NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    
ALTER TABLE withdrawals
ADD COLUMN IF NOT EXISTS mobile_money_number VARCHAR(30);

CREATE TABLE IF NOT EXISTS wallets (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL UNIQUE REFERENCES users(id),
  balance_xof BIGINT NOT NULL DEFAULT 0 CHECK (balance_xof >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS deposits (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id),
  country_code VARCHAR(10) NOT NULL,
  currency VARCHAR(10) NOT NULL,
  local_amount NUMERIC(20,2) NOT NULL,
  exchange_rate NUMERIC(20,10) NOT NULL,
  amount_xof BIGINT NOT NULL CHECK (amount_xof >= 3000),
  provider_reference VARCHAR(150) UNIQUE,
  checkout_url TEXT,
  status VARCHAR(20) NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'paid', 'failed', 'cancelled')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  confirmed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS wallet_transactions (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id),
  deposit_id BIGINT NOT NULL UNIQUE REFERENCES deposits(id),
  type VARCHAR(20) NOT NULL DEFAULT 'deposit',
  amount_xof BIGINT NOT NULL CHECK (amount_xof > 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS roulette_reward_state (
  user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  cycle_number INTEGER NOT NULL DEFAULT 1,
  played_in_cycle BOOLEAN NOT NULL DEFAULT FALSE,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS roulette_reward_transactions (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  cycle_number INTEGER NOT NULL,
  amount_xof BIGINT NOT NULL DEFAULT 500 CHECK (amount_xof = 500),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(user_id, cycle_number)
);

CREATE TABLE IF NOT EXISTS video_reward_state (
  user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  cycle_number INTEGER NOT NULL DEFAULT 1,
  completed_in_cycle INTEGER NOT NULL DEFAULT 0,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS video_watch_sessions (
  id UUID PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  video_id VARCHAR(20) NOT NULL,
  cycle_number INTEGER NOT NULL,
  expected_seconds INTEGER NOT NULL,
  watched_seconds INTEGER NOT NULL DEFAULT 0,
  last_heartbeat_at TIMESTAMPTZ,
  started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ,
  UNIQUE(user_id, cycle_number, video_id)
);

CREATE TABLE IF NOT EXISTS video_reward_transactions (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id),
  cycle_number INTEGER NOT NULL,
  video_id VARCHAR(20) NOT NULL,
  amount_xof BIGINT NOT NULL DEFAULT 500 CHECK (amount_xof = 500),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(user_id, cycle_number, video_id)
);

  `);
}

/* =========================================
   SANTÉ DU SERVEUR
========================================= */

app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      ok: true,
      service: "WIN CASH",
      database: "connected",
      realMoneyEnabled: false
    });
  } catch (err) {
    res.status(503).json({
      ok: false,
      service: "WIN CASH",
      database: "unavailable"
    });
  }
});

/* =========================================
   INSCRIPTION
========================================= */

app.post("/api/auth/register", authLimiter, async (req, res) => {
  try {
    const firstName = cleanText(req.body.firstName, 80);
    const lastName = cleanText(req.body.lastName, 80);
    const email = cleanText(req.body.email, 254).toLowerCase();
    const phone = cleanText(req.body.phone, 30);

    const referralCode = cleanText(
      req.body.referralCode,
      30
    ).toUpperCase();

    const password = typeof req.body.password === "string"
      ? req.body.password
      : "";

    if (!firstName || !lastName || !validEmail(email) || !phone) {
      return res.status(400).json({
        error: "Vérifie ton nom, prénom, e-mail et téléphone."
      });
    }

    if (password.length < 10 || password.length > 200) {
      return res.status(400).json({
        error: "Le mot de passe doit contenir au moins 10 caractères."
      });
    }

    const salt = crypto.randomBytes(16).toString("hex");

    const newReferralCode =
      "WC" + crypto.randomBytes(4).toString("hex").toUpperCase();

    const passwordHash = await hashPassword(password, salt);

    const result = await pool.query(
      
       `INSERT INTO users
        (first_name,last_name,email,phone,password_hash,password_salt,
         referral_code,referred_by,activation_status)
        VALUES
        ($1,$2,$3,$4,$5,$6,$7,
         (SELECT id FROM users WHERE referral_code = $8),
         'pending')

       RETURNING id,first_name,last_name,email,phone,role,created_at,
                 referral_code,activation_status,activated_at`,
      [
        firstName,
        lastName,
        email,
        phone,
        passwordHash,
        salt,
        newReferralCode,
        referralCode || null
      ]
    );

    req.session.regenerate(err => {
      if (err) {
        return res.status(500).json({
          error: "Impossible d'ouvrir la session."
        });
      }

      req.session.userId = result.rows[0].id;

      req.session.save(saveErr => {
        if (saveErr) {
          return res.status(500).json({
            error: "Session non enregistrée."
          });
        }

        res.status(201).json({
          user: publicUser(result.rows[0])
        });
      });
    });
  } catch (err) {
    if (err.code === "23505") {
      return res.status(409).json({
        error: "Cette adresse e-mail possède déjà un compte."
      });
    }

    console.error("Registration error:", err.message);

    res.status(500).json({
      error: "Une erreur est survenue pendant l'inscription."
    });
  }
});

/* =========================================
   CONNEXION
========================================= */

app.post("/api/auth/login", authLimiter, async (req, res) => {
  try {
    const email = cleanText(req.body.email, 254).toLowerCase();

    const password = typeof req.body.password === "string"
      ? req.body.password
      : "";

    const result = await pool.query(
      "SELECT * FROM users WHERE email=$1",
      [email]
    );

    const user = result.rows[0];

    if (
      !user ||
      !(await passwordMatches(
        password,
        user.password_salt,
        user.password_hash
      ))
    ) {
      return res.status(401).json({
        error: "Adresse e-mail ou mot de passe incorrect."
      });
    }

    req.session.regenerate(err => {
      if (err) {
        return res.status(500).json({
          error: "Impossible d'ouvrir la session."
        });
      }

      req.session.userId = user.id;

      req.session.save(saveErr => {
        if (saveErr) {
          return res.status(500).json({
            error: "Session non enregistrée."
          });
        }

        res.json({
          user: publicUser(user)
        });
      });
    });
  } catch (err) {
    console.error("Login error:", err.message);

    res.status(500).json({
      error: "Une erreur est survenue pendant la connexion."
    });
  }
});

/* =========================================
   UTILISATEUR CONNECTÉ
========================================= */

app.get("/api/auth/me", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id,first_name,last_name,email,phone,country_code,currency,
       role,created_at,referral_code,activation_status,activated_at
       FROM users
       WHERE id=$1`,
      [req.session.userId]
    );

    if (!result.rows[0]) {
      return req.session.destroy(() => {
        res.status(401).json({
          error: "Session expirée."
        });
      });
    }

    res.json({
      user: publicUser(result.rows[0])
    });
  } catch (err) {
    console.error("Session user error:", err.message);

    res.status(500).json({
      error: "Impossible de vérifier la session."
    });
  }
});

/* =========================================
   MODIFICATION DU PROFIL
========================================= */

app.put("/api/member/profile", requireAuth, requireActive, async (req, res) => {
  try {
    const firstName = cleanText(req.body.firstName, 80);
    const lastName = cleanText(req.body.lastName, 80);
    const email = cleanText(req.body.email, 254).toLowerCase();
    const phone = cleanText(req.body.phone, 30);

    if (!firstName || !lastName || !validEmail(email) || !phone) {
      return res.status(400).json({
        error: "Vérifie ton prénom, ton nom, ton e-mail et ton téléphone."
      });
    }

    const result = await pool.query(
      `UPDATE users
       SET first_name=$1,
           last_name=$2,
           email=$3,
           phone=$4,
           updated_at=NOW()
       WHERE id=$5
       RETURNING id,first_name,last_name,email,phone,role,created_at,
                 referral_code,activation_status,activated_at`,
      [firstName, lastName, email, phone, req.session.userId]
    );

    if (!result.rows[0]) {
      return res.status(404).json({
        error: "Compte introuvable."
      });
    }

    res.json({
      ok: true,
      user: publicUser(result.rows[0])
    });
  } catch (err) {
    if (err.code === "23505") {
      return res.status(409).json({
        error: "Cette adresse e-mail est déjà utilisée."
      });
    }

    console.error("Profile update error:", err.message);

    res.status(500).json({
      error: "Impossible de modifier le profil."
    });
  }
});

/* =========================================
   ENVOI DE DOCUMENTS CHIFFRÉS
========================================= */

app.post(
  "/api/member/documents",
  requireAuth,
  requireActive,
  privateUpload.single("document"),
  async (req, res) => {
    try {
      const allowedDocumentTypes = [
        "national_id",
        "passport",
        "drivers_license",
        "voter_card",
        "biometric_card",
        "student_card",
        "school_card"
      ];

      const documentType = cleanText(req.body.documentType, 40);

      if (!allowedDocumentTypes.includes(documentType)) {
        return res.status(400).json({
          error: "Type de document non accepté."
        });
      }

      if (!req.file) {
        return res.status(400).json({
          error: "Choisis un document à envoyer."
        });
      }

      const {
        encryptedData,
        iv,
        authTag
      } = encryptDocument(req.file.buffer);

      await pool.query(
        `INSERT INTO member_documents
         (user_id,document_type,original_name,mime_type,
          encrypted_data,encryption_iv,auth_tag)
         VALUES ($1,$2,$3,$4,$5,$6,$7)`,
        [
          req.session.userId,
          documentType,
          cleanText(req.file.originalname, 255),
          req.file.mimetype,
          encryptedData,
          iv,
          authTag
        ]
      );

      res.status(201).json({
        ok: true,
        message: "Document envoyé de manière chiffrée."
      });
    } catch (err) {
      console.error("Document upload error:", err.message);

      res.status(500).json({
        error: "Impossible d'envoyer le document."
      });
    }
  }
);

/* =========================================
   LISTE DES DOCUMENTS DU MEMBRE
========================================= */

app.get("/api/member/documents", requireAuth, requireActive, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id,document_type,original_name,mime_type,
              status,submitted_at,reviewed_at
       FROM member_documents
       WHERE user_id=$1
       ORDER BY submitted_at DESC`,
      [req.session.userId]
    );

    res.json({
      documents: result.rows
    });
  } catch (err) {
    console.error("Member documents list error:", err.message);

    res.status(500).json({
      error: "Impossible de charger tes documents."
    });
  }
});

/* =========================================
   DÉCONNEXION
========================================= */


app.post("/api/auth/logout", (req, res) => {
  const finishLogout = () => {
    res.clearCookie("wincash.sid", {
      httpOnly: true,
      sameSite: "lax",
      secure: isProduction,
      path: "/"
    });

    return res.json({ ok: true });
  };

  if (!req.session) {
    return finishLogout();
  }

  req.session.destroy(err => {
    if (err) {
      console.error("Logout error:", err.message);
      return res.status(500).json({
        error: "Déconnexion impossible."
      });
    }

    return finishLogout();
  });
});


/* =========================================
   VIDÉOS RÉMUNÉRÉES — WIN CASH
========================================= */
const PAID_VIDEO_IDS = ["2jvmzhO3TGg", "5YsDbyY-UYU", "ETRbmfLSMhU"];

app.get("/api/videos/status", requireAuth, requireActive, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const uid = req.session.userId;
    const referrals = await client.query(
      `SELECT COUNT(*)::int AS total FROM users
       WHERE referred_by = $1 AND activation_status = 'active'`, [uid]);
    const activeReferrals = referrals.rows[0].total;
    await client.query(
      `INSERT INTO video_reward_state(user_id) VALUES($1) ON CONFLICT(user_id) DO NOTHING`, [uid]);
    let state = (await client.query(
      `SELECT * FROM video_reward_state WHERE user_id=$1 FOR UPDATE`, [uid])).rows[0];
    // Chaque nouveau cycle après le premier exige cinq filleuls actifs supplémentaires.
    while (state.completed_in_cycle >= 3 && activeReferrals >= state.cycle_number * 5) {
      state = (await client.query(
        `UPDATE video_reward_state SET cycle_number=cycle_number+1, completed_in_cycle=0, updated_at=NOW()
         WHERE user_id=$1 RETURNING *`, [uid])).rows[0];
    }
    const rewards = await client.query(
      `SELECT video_id FROM video_reward_transactions WHERE user_id=$1 AND cycle_number=$2`,
      [uid, state.cycle_number]);
    const earned = await client.query(
      `SELECT COALESCE(SUM(amount_xof),0)::int AS total FROM video_reward_transactions WHERE user_id=$1 AND cycle_number=$2`,
      [uid, state.cycle_number]);
    await client.query("COMMIT");
    res.json({ cycleNumber: state.cycle_number, completedInCycle: state.completed_in_cycle,
      completedVideoIds: rewards.rows.map(x => x.video_id), earnedInCycle: earned.rows[0].total,
      activeReferrals, unlocked: state.completed_in_cycle < 3 || activeReferrals >= state.cycle_number * 5 });
  } catch (error) {
    await client.query("ROLLBACK"); console.error("Video status error:", error.message);
    res.status(500).json({ error: "Impossible de charger le programme vidéo." });
  } finally { client.release(); }
});

app.post("/api/videos/start", requireAuth, requireActive, async (req, res) => {
  try {
    const videoId = String(req.body.videoId || "");
    if (!PAID_VIDEO_IDS.includes(videoId)) return res.status(400).json({ error: "Vidéo non autorisée." });
    const uid = req.session.userId;
    const ref = await pool.query(`SELECT COUNT(*)::int AS total FROM users WHERE referred_by=$1 AND activation_status='active'`, [uid]);
    await pool.query(`INSERT INTO video_reward_state(user_id) VALUES($1) ON CONFLICT(user_id) DO NOTHING`, [uid]);
    const state = (await pool.query(`SELECT * FROM video_reward_state WHERE user_id=$1`, [uid])).rows[0];
    if (state.completed_in_cycle >= 3) return res.status(403).json({ error: "Votre expérience vidéo est expirée ! Veuillez parrainer de nouveaux membres pour bénéficier d'une nouvelle expérience vidéo WIN CASH." });
    if (state.completed_in_cycle > 0 && ref.rows[0].total < (state.cycle_number - 1) * 5) return res.status(403).json({ error: "Parraine cinq nouveaux membres actifs pour débloquer la prochaine expérience." });
    const already = await pool.query(`SELECT 1 FROM video_reward_transactions WHERE user_id=$1 AND cycle_number=$2 AND video_id=$3`, [uid,state.cycle_number,videoId]);
    if (already.rowCount) return res.status(409).json({ error: "Cette vidéo a déjà été rémunérée." });
    const open = await pool.query(`SELECT id FROM video_watch_sessions WHERE user_id=$1 AND cycle_number=$2 AND video_id=$3 AND completed_at IS NULL`, [uid,state.cycle_number,videoId]);
    if (open.rowCount) return res.json({ sessionId: open.rows[0].id });
    const durationSeconds = Number(req.body.durationSeconds);
    if (!Number.isInteger(durationSeconds) || durationSeconds < 5 || durationSeconds > 360) {
      return res.status(400).json({ error: "Durée de vidéo invalide. Vérifiez que la vidéo dure six minutes maximum." });
    }
    const sessionId = crypto.randomUUID();
    // Durée communiquée par le lecteur; le serveur la borne et contrôle la progression.
    await pool.query(`INSERT INTO video_watch_sessions(id,user_id,video_id,cycle_number,expected_seconds,last_heartbeat_at)
      VALUES($1,$2,$3,$4,$5,NOW())`, [sessionId,uid,videoId,state.cycle_number,durationSeconds]);
    res.status(201).json({ sessionId });
  } catch (error) { console.error("Video start error:", error.message); res.status(500).json({ error: "Impossible de démarrer cette vidéo." }); }
});

app.post("/api/videos/heartbeat", requireAuth, requireActive, async (req, res) => {
  try {
    const seconds = Math.max(0, Math.min(12, Number(req.body.watchedSeconds) || 0));
    const result = await pool.query(
      `UPDATE video_watch_sessions
       SET watched_seconds=LEAST(expected_seconds, watched_seconds + LEAST($1,
             GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (NOW()-COALESCE(last_heartbeat_at,started_at)))+2)::int))),
           last_heartbeat_at=NOW()
       WHERE id=$2 AND user_id=$3 AND completed_at IS NULL RETURNING watched_seconds,expected_seconds`,
      [seconds,req.body.sessionId,req.session.userId]);
    if (!result.rowCount) return res.status(404).json({ error: "Session vidéo introuvable." });
    res.json({ ok: true, watchedSeconds: result.rows[0].watched_seconds });
  } catch (error) { res.status(500).json({ error: "Impossible d'enregistrer la progression." }); }
});

app.post("/api/videos/complete", requireAuth, requireActive, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const uid = req.session.userId;
    const session = (await client.query(
      `SELECT * FROM video_watch_sessions WHERE id=$1 AND user_id=$2 FOR UPDATE`, [req.body.sessionId,uid])).rows[0];
    if (!session) { await client.query("ROLLBACK"); return res.status(404).json({ error: "Session vidéo introuvable." }); }
    if (session.completed_at) { await client.query("COMMIT"); return res.json({ ok: true, credited: false, message: "Cette vidéo a déjà été traitée." }); }
    const minimum = Math.max(10, Math.ceil(session.expected_seconds * 0.9));
    if (session.watched_seconds < minimum) { await client.query("ROLLBACK"); return res.status(409).json({ error: "La vidéo n'a pas été regardée suffisamment longtemps. Continuez la lecture jusqu'à la fin." }); }
    const reward = await client.query(
      `INSERT INTO video_reward_transactions(user_id,cycle_number,video_id,amount_xof)
       VALUES($1,$2,$3,500) ON CONFLICT(user_id,cycle_number,video_id) DO NOTHING RETURNING id`,
      [uid,session.cycle_number,session.video_id]);
    if (!reward.rowCount) { await client.query("ROLLBACK"); return res.status(409).json({ error: "Cette vidéo a déjà été rémunérée." }); }
    await client.query(`INSERT INTO wallets(user_id,balance_xof) VALUES($1,0) ON CONFLICT(user_id) DO NOTHING`, [uid]);
    await client.query(`UPDATE wallets SET balance_xof=balance_xof+500,updated_at=NOW() WHERE user_id=$1`, [uid]);
    await client.query(`UPDATE video_reward_state SET completed_in_cycle=completed_in_cycle+1,updated_at=NOW() WHERE user_id=$1 AND cycle_number=$2`, [uid,session.cycle_number]);
    await client.query(`UPDATE video_watch_sessions SET completed_at=NOW() WHERE id=$1`, [session.id]);
    await client.query("COMMIT");
    res.json({ ok: true, credited: true, amountXof: 500, message: "Vidéo terminée : 500 FCFA crédités automatiquement." });
  } catch (error) { await client.query("ROLLBACK"); console.error("Video reward error:", error.message); res.status(500).json({ error: "Le crédit de la récompense a échoué." }); }
  finally { client.release(); }
});

/* =========================================
   ROULETTE WIN CASH — RÉCOMPENSE GARANTIE
========================================= */
app.get("/api/games/roulette/status", requireAuth, requireActive, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const uid = req.session.userId;
    await client.query(
      `INSERT INTO roulette_reward_state(user_id) VALUES($1)
       ON CONFLICT(user_id) DO NOTHING`, [uid]);
    const state = (await client.query(
      `SELECT * FROM roulette_reward_state WHERE user_id=$1 FOR UPDATE`, [uid])).rows[0];
    const referrals = await client.query(
      `SELECT COUNT(*)::int AS total FROM users
       WHERE referred_by=$1 AND activation_status='active'`, [uid]);
    const activeReferrals = referrals.rows[0].total;
    let current = state;
    if (current.played_in_cycle && activeReferrals >= current.cycle_number * 5) {
      current = (await client.query(
        `UPDATE roulette_reward_state
         SET cycle_number=cycle_number+1, played_in_cycle=FALSE, updated_at=NOW()
         WHERE user_id=$1 RETURNING *`, [uid])).rows[0];
    }
    await client.query("COMMIT");
    res.json({
      cycleNumber: current.cycle_number,
      played: current.played_in_cycle,
      activeReferrals,
      referralsRequired: current.cycle_number * 5,
      canPlay: !current.played_in_cycle
    });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Roulette status error:", error.message);
    res.status(500).json({ error: "Impossible de charger le jeu." });
  } finally { client.release(); }
});

app.post("/api/games/roulette/play", requireAuth, requireActive, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const uid = req.session.userId;
    await client.query(
      `INSERT INTO roulette_reward_state(user_id) VALUES($1)
       ON CONFLICT(user_id) DO NOTHING`, [uid]);
    let state = (await client.query(
      `SELECT * FROM roulette_reward_state WHERE user_id=$1 FOR UPDATE`, [uid])).rows[0];
    const referrals = await client.query(
      `SELECT COUNT(*)::int AS total FROM users
       WHERE referred_by=$1 AND activation_status='active'`, [uid]);
    const activeReferrals = referrals.rows[0].total;

    if (state.played_in_cycle) {
      if (activeReferrals < state.cycle_number * 5) {
        await client.query("ROLLBACK");
        return res.status(403).json({
          error: "Votre expérience de jeu est terminée ! Veuillez parrainer cinq nouveaux membres actifs pour bénéficier d'une nouvelle expérience de jeu WIN CASH.",
          played: true,
          activeReferrals,
          referralsRequired: state.cycle_number * 5
        });
      }
      state = (await client.query(
        `UPDATE roulette_reward_state
         SET cycle_number=cycle_number+1, played_in_cycle=FALSE, updated_at=NOW()
         WHERE user_id=$1 RETURNING *`, [uid])).rows[0];
    }

    const reward = await client.query(
      `INSERT INTO roulette_reward_transactions(user_id,cycle_number,amount_xof)
       VALUES($1,$2,500)
       ON CONFLICT(user_id,cycle_number) DO NOTHING RETURNING id`,
      [uid, state.cycle_number]);
    if (!reward.rowCount) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "Cette participation a déjà été enregistrée." });
    }

    await client.query(
      `INSERT INTO wallets(user_id,balance_xof) VALUES($1,0)
       ON CONFLICT(user_id) DO NOTHING`, [uid]);
    await client.query(
      `UPDATE wallets SET balance_xof=balance_xof+500,updated_at=NOW()
       WHERE user_id=$1`, [uid]);
    await client.query(
      `UPDATE roulette_reward_state SET played_in_cycle=TRUE,updated_at=NOW()
       WHERE user_id=$1`, [uid]);
    await client.query("COMMIT");
    res.json({
      ok: true,
      won: true,
      credited: true,
      amountXof: 500,
      message: "Félicitations ! Vous avez gagné 500 FCFA. Votre Solde Fortune a été crédité."
    });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Roulette play error:", error.message);
    res.status(500).json({ error: "Impossible d'enregistrer votre participation." });
  } finally { client.release(); }
});

/* =========================================
   INSTALLATION DES MODULES
========================================= */

installPayments(app, pool, requireAuth);
installDeposits(app, pool, requireAuth);
installAdmin(app, pool, requireAuth);
installSupport(app, pool, requireAuth);
installWithdrawals(app, pool, requireAuth);
/* =========================================
   FICHIERS PUBLICS
========================================= */

app.use(express.static(
  path.join(__dirname, "public"),
  { extensions: ["html"] }
));

app.get("*", (_req, res) => {
  res.sendFile(
    path.join(__dirname, "public", "index.html")
  );
});

/* =========================================
   DÉMARRAGE UNIQUE DU SERVEUR
========================================= */

initializeDatabase()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log(`WIN CASH listening on ${PORT}`);
    });
  })
  .catch(err => {
    console.error("Database initialization failed:", err.message);
    process.exit(1);
  });
