// ============================================================
// auth.js  -  AUTHENTICATION & AUTHORIZATION  (mounted at /auth)
//
// Contains ONLY authentication / account APIs:
//   Register, Verify OTP, Resend OTP, Login, Refresh, Logout,
//   Logout All, Forgot Password, Reset Password, My Profile,
//   Update Profile, Email-change OTP, Delete My Account,
//   Apply To Become Exhibitor, Exhibitor Request Status.
//
// Also exports the auth(...roles) middleware as router.auth,
// which Organizer.js, Exhibitor.js and Attendee.js import.
// ============================================================

var express = require("express");
var bcrypt = require("bcryptjs");
var jwt = require("jsonwebtoken");
var crypto = require("crypto");
var rateLimit = require("express-rate-limit");
var { z } = require("zod");
var { MongoClient, ObjectId } = require("mongodb");
var sendemail = require("../Services/emailservice");

require("dotenv").config();

var router = express.Router();

/* ================= CONFIG ================= */

var ACCESS_TTL = "5m";
var REFRESH_DAYS = 7;
var MAX_ATTEMPTS = 5;
var LOCK_MINUTES = 15;
var BCRYPT_COST = 12;

var OTP_MINUTES = 10;
var OTP_MAX_ATTEMPTS = 5;
var OTP_COOLDOWN_SEC = 60;
var OTP_MAX_SENDS = 5;

var isProd = process.env.NODE_ENV === "production";

/* ================= DATABASE ================= */

// Database name is managed through .env

if (!process.env.MONGO_URL) {
  throw new Error("MONGO_URL is missing from .env file");
}

if (!process.env.DATABASE_NAME) {
  throw new Error("DATABASE_NAME is missing from .env file");
}

if (!process.env.SECRET_KEY) {
  throw new Error("SECRET_KEY is missing from .env file");
}

var DB_NAME = process.env.DATABASE_NAME.trim();

if (DB_NAME !== "EventSphereManagement") {
  throw new Error(
    "Incorrect database name. Expected EventSphereManagement but received: " + DB_NAME
  );
}

var mongoserver = new MongoClient(process.env.MONGO_URL, {
  maxPoolSize: 50,
});

// Explicit database selection
var db = mongoserver.db(DB_NAME);

// Collections
var users = db.collection("users");
var refreshTokens = db.collection("refresh_tokens");
var otps = db.collection("otps");
var exhibitorReqs = db.collection("exhibitor_requests");

/* ================= DATABASE INITIALIZATION ================= */

var ready = (async function () {

  await mongoserver.connect();

  console.log("MongoDB Connected Successfully!");
  console.log("Selected Database:", db.databaseName);

  await users.createIndex(
    { email: 1 },
    { unique: true }
  );

  await refreshTokens.createIndex({ tokenHash: 1 });
  await refreshTokens.createIndex({ userId: 1 });

  await refreshTokens.createIndex(
    { expiresAt: 1 },
    { expireAfterSeconds: 0 }
  );

  await otps.createIndex(
    { email: 1, purpose: 1 },
    { unique: true }
  );

  await otps.createIndex(
    { purgeAt: 1 },
    { expireAfterSeconds: 0 }
  );

  await exhibitorReqs.createIndex({
    userId: 1,
    status: 1,
  });

  // IMPORTANT:
  // Do not create a TTL index on pendingExpiresAt.
  // A TTL index would delete the entire user document.

  // Existing users without status become active.
  await users.updateMany(
    { status: { $exists: false } },
    {
      $set: {
        status: "active",
        emailVerified: true,
      },
    }
  );

  console.log("Database indexes created successfully");

})();

ready.catch(function (error) {
  console.error("Database initialization failed:", error);
  process.exit(1);
});

// Wait for database before processing requests.
router.use(async function (req, res, next) {
  try {
    await ready;
    next();
  } catch (error) {
    return res.status(503).json({
      Message: "Service unavailable",
    });
  }
});

/* ================= HELPERS ================= */

var sha256 = function (value) {
  return crypto
    .createHash("sha256")
    .update(value)
    .digest("hex");
};

var randomToken = function () {
  return crypto.randomBytes(48).toString("hex");
};

var DUMMY_HASH = bcrypt.hashSync(
  "dummy-password-for-timing",
  BCRYPT_COST
);

// Safely send email without crashing the API.
var safeEmail = async function (to, subject, body) {
  try {
    await sendemail(to, subject, body);
    return true;
  } catch (error) {
    console.error("Email sending failed:", error.message);
    return false;
  }
};

var serverError = function (res, error) {
  console.error(error);

  return res.status(500).json({
    Message: "Something went wrong",
  });
};

/* ================= JWT ================= */

var signAccess = function (user) {
  return jwt.sign(
    {
      id: user._id.toString(),
      role: user.role,
    },
    process.env.SECRET_KEY,
    {
      expiresIn: ACCESS_TTL,
      algorithm: "HS256",
    }
  );
};

var cookieOptions = {
  httpOnly: true,
  secure: isProd,
  sameSite: "strict",
  maxAge: REFRESH_DAYS * 24 * 60 * 60 * 1000,
  path: "/",
};

async function startSession(user, res) {

  var raw = randomToken();

  await refreshTokens.insertOne({
    userId: user._id,
    tokenHash: sha256(raw),
    expiresAt: new Date(
      Date.now() + REFRESH_DAYS * 24 * 60 * 60 * 1000
    ),
    createdAt: new Date(),
  });

  res.cookie("refreshToken", raw, cookieOptions);

  return signAccess(user);
}

/* ================= OTP HELPERS ================= */

// purpose: verify or reset

var hashOtp = function (email, purpose, otp) {
  return crypto
    .createHmac("sha256", process.env.SECRET_KEY)
    .update(email + ":" + purpose + ":" + otp)
    .digest("hex");
};

async function sendOtp(user, purpose) {

  var now = new Date();

  var old = await otps.findOne({
    email: user.email,
    purpose: purpose,
  });

  var sends = 0;
  var windowStart = now;

  if (old) {

    if (
      now - old.createdAt <
      OTP_COOLDOWN_SEC * 1000
    ) {
      return false;
    }

    if (
      now - old.windowStart <
      60 * 60 * 1000
    ) {

      if (old.sends >= OTP_MAX_SENDS) {
        return false;
      }

      sends = old.sends;
      windowStart = old.windowStart;
    }
  }

  var otp = String(
    crypto.randomInt(100000, 1000000)
  );

  var expiresAt = new Date(
    now.getTime() + OTP_MINUTES * 60 * 1000
  );

  var purgeAt = new Date(
    Math.max(
      expiresAt.getTime(),
      windowStart.getTime() + 60 * 60 * 1000
    )
  );

  try {

    await otps.updateOne(
      {
        email: user.email,
        purpose: purpose,
      },
      {
        $set: {
          otpHash: hashOtp(
            user.email,
            purpose,
            otp
          ),
          attempts: 0,
          createdAt: now,
          expiresAt: expiresAt,
          windowStart: windowStart,
          sends: sends + 1,
          purgeAt: purgeAt,
        },
      },
      { upsert: true }
    );

  } catch (error) {

    if (error && error.code === 11000) {
      return false;
    }

    throw error;
  }

  if (!isProd) {
    console.log(
      "[DEV ONLY] " + purpose + " OTP for " +
      user.email + ": " + otp
    );
  }

var subject =
  purpose === "verify"
    ? "Verify Your Email | EventSphere"
    : "Password Reset OTP | EventSphere";

var verifyUrl = "http://localhost:5000/auth/verify-otp";
var resendUrl = "http://localhost:5000/auth/resend-otp";

var message = `
<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>EventSphere Email Verification</title>
</head>

<body style="
  margin: 0;
  padding: 0;
  background-color: #f3f4f6;
  font-family: Arial, Helvetica, sans-serif;
">

  <table width="100%" cellpadding="0" cellspacing="0"
    style="background-color: #f3f4f6; padding: 35px 15px;">

    <tr>
      <td align="center">

        <table width="600" cellpadding="0" cellspacing="0"
          style="
            max-width: 600px;
            width: 100%;
            background-color: #ffffff;
            border-radius: 12px;
            overflow: hidden;
          ">

          <!-- Header -->
          <tr>
            <td align="center"
              style="
                background-color: #172554;
                padding: 30px 20px;
                color: #ffffff;
              ">

              <h1 style="
                margin: 0;
                font-size: 28px;
                letter-spacing: 1px;
              ">
                EventSphere
              </h1>

              <p style="
                margin: 8px 0 0;
                color: #bfdbfe;
                font-size: 13px;
              ">
                Your Events. Your Experience.
              </p>

            </td>
          </tr>

          <!-- Main Content -->
          <tr>
            <td style="padding: 35px 30px; color: #374151;">

              <h2 style="
                margin-top: 0;
                color: #172554;
                font-size: 23px;
              ">
                ${purpose === "verify"
                  ? "Verify Your Email Address"
                  : "Reset Your Password"}
              </h2>

              <p style="font-size: 15px; line-height: 1.7;">
                Dear ${user.name || "User"},
              </p>

              <p style="font-size: 15px; line-height: 1.7;">
                ${purpose === "verify"
                  ? "Thank you for registering with EventSphere! To complete your registration, please verify your email address using the OTP below."
                  : "We received a request to reset your EventSphere account password. Use the OTP below to continue."}
              </p>

              <!-- OTP Box -->
              <table width="100%" cellpadding="0" cellspacing="0">
                <tr>
                  <td align="center"
                    style="
                      background-color: #eff6ff;
                      border: 1px dashed #2563eb;
                      border-radius: 8px;
                      padding: 22px;
                    ">

                    <p style="
                      margin: 0 0 10px;
                      color: #475569;
                      font-size: 13px;
                    ">
                      YOUR ONE-TIME PASSWORD
                    </p>

                    <h1 style="
                      margin: 0;
                      color: #1d4ed8;
                      font-size: 34px;
                      letter-spacing: 8px;
                    ">
                      ${otp}
                    </h1>

                    <p style="
                      margin: 12px 0 0;
                      font-size: 12px;
                      color: #64748b;
                    ">
                      Valid for ${OTP_MINUTES} minutes
                    </p>

                  </td>
                </tr>
              </table>

              <!-- Verify Button -->
              <div style="text-align: center; margin: 30px 0;">

                <a href="${verifyUrl}"
                  style="
                    display: inline-block;
                    background-color: #1d4ed8;
                    color: #ffffff;
                    text-decoration: none;
                    padding: 14px 32px;
                    border-radius: 6px;
                    font-size: 15px;
                    font-weight: bold;
                  ">
                  ${purpose === "verify"
                    ? "Verify Email Address"
                    : "Open Verification Page"}
                </a>

              </div>

              <p style="
                font-size: 14px;
                line-height: 1.7;
                color: #64748b;
                text-align: center;
              ">
                Didn't receive the OTP or has it expired?
                <a href="${resendUrl}"
                  style="
                    color: #1d4ed8;
                    font-weight: bold;
                    text-decoration: none;
                  ">
                  Resend OTP
                </a>
              </p>

              <hr style="
                border: none;
                border-top: 1px solid #e5e7eb;
                margin: 25px 0;
              ">

              <p style="
                font-size: 13px;
                line-height: 1.7;
                color: #64748b;
              ">
                <strong>Security Notice:</strong>
                Never share your OTP with anyone. EventSphere
                will never ask you to disclose your verification code.
                If you did not initiate this request, you can safely
                ignore this email.
              </p>

            </td>
          </tr>

          <!-- Footer -->
          <tr>
            <td align="center"
              style="
                background-color: #f8fafc;
                padding: 22px;
                color: #94a3b8;
                font-size: 12px;
                line-height: 1.7;
              ">

              <p style="margin: 0;">
                © ${new Date().getFullYear()} EventSphere Management.
                All rights reserved.
              </p>

              <p style="margin: 5px 0 0;">
                This is an automated email. Please do not reply.
              </p>

            </td>
          </tr>

        </table>

      </td>
    </tr>
  </table>

</body>
</html>
`;


  // var subject =
  //   purpose === "verify"
  //     ? "Verify your email"
  //     : "Password Reset OTP";

  // var message =
  //   purpose === "verify"
  //     ? "Dear " + user.name +
  //       "! Your verification OTP is " + otp +
  //       ". It is valid for " + OTP_MINUTES +
  //       " minutes. Do not share it with anyone."
  //     : "Your password reset OTP is " + otp +
  //       ". It is valid for " + OTP_MINUTES +
  //       " minutes. If you did not request this, ignore this email.";

  var emailSent = await safeEmail(
    user.email,
    subject,
    message
  );

  return emailSent;
}

// Verify OTP. A correct OTP can only be used once.

async function checkOtp(email, purpose, otp) {

  var result = await otps.findOneAndUpdate(
    {
      email: email,
      purpose: purpose,
      expiresAt: { $gt: new Date() },
      attempts: { $lt: OTP_MAX_ATTEMPTS },
    },
    {
      $inc: { attempts: 1 },
    },
    {
      returnDocument: "after",
    }
  );

  var doc =
    result && result.value !== undefined
      ? result.value
      : result;

  if (!doc) {
    return false;
  }

  var a = Buffer.from(doc.otpHash, "hex");

  var b = Buffer.from(
    hashOtp(email, purpose, otp),
    "hex"
  );

  if (
    a.length !== b.length ||
    !crypto.timingSafeEqual(a, b)
  ) {
    return false;
  }

  var deleted = await otps.deleteOne({
    _id: doc._id,
  });

  return deleted.deletedCount === 1;
}

/* ================= VALIDATION ================= */

var emailField = z
  .string()
  .trim()
  .toLowerCase()
  .email()
  .max(100);

var otpField = z
  .coerce
  .string()
  .trim()
  .regex(/^\d{6}$/, "OTP must be 6 digits");

var passwordField = z
  .string()
  .min(8, "Password min 8 characters")
  .max(72, "Password max 72 characters")
  .regex(/[a-z]/, "Password needs a lowercase letter")
  .regex(/[A-Z]/, "Password needs an uppercase letter")
  .regex(/[0-9]/, "Password needs a number")
  .regex(
    /[^A-Za-z0-9]/,
    "Password needs a special character"
  );

var registerSchema = z.object({

  name: z
    .string()
    .trim()
    .min(2)
    .max(60)
    .regex(
      /^[\p{L}\p{N} .'-]+$/u,
      "Invalid characters in name"
    ),

  email: emailField,
  password: passwordField,

  role: z
    .enum(["Attendee", "Exhibitor"])
    .default("Attendee"),

  companyName: z
    .string()
    .trim()
    .min(2)
    .max(100)
    .optional(),

  termsAccepted: z
    .boolean()
    .refine(
      function (value) {
        return value === true;
      },
      "You must accept the terms and conditions"
    ),

})
.strict()
.refine(
  function (data) {
    return (
      data.role !== "Exhibitor" ||
      !!data.companyName
    );
  },
  {
    message: "Company name is required for exhibitors",
    path: ["companyName"],
  }
);

var loginSchema = z.object({
  email: emailField,
  password: z.string().min(1).max(72),
}).strict();

var emailOnlySchema = z.object({
  email: emailField,
}).strict();

var verifyOtpSchema = z.object({
  email: emailField,
  otp: otpField,
}).strict();

var resetSchema = z.object({
  email: emailField,
  otp: otpField,
  password: passwordField,
}).strict();

var applySchema = z.object({
  companyName: z.string().trim().min(2).max(100),
}).strict();

var deleteMeSchema = z.object({
  password: z.string().min(1).max(72),
}).strict();

var validate = function (schema) {

  return function (req, res, next) {

    var result = schema.safeParse(req.body);

    if (!result.success) {

      return res.status(400).json({
        Message: "Validation failed",
        Errors: result.error.issues.map(function (issue) {
          return issue.message;
        }),
      });
    }

    req.body = result.data;
    next();
  };
};

/* ================= RATE LIMITS ================= */

var limiter = function (minutes, max) {

  return rateLimit({
    windowMs: minutes * 60 * 1000,
    max: max,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      Message: "Too many requests, please try again later",
    },
  });
};

var loginLimiter = limiter(15, 10);
var registerLimiter = limiter(60, 10);
var otpSendLimiter = limiter(60, 5);
var otpCheckLimiter = limiter(15, 10);
var deleteMeLimiter = limiter(15, 5);

/* ================= AUTH MIDDLEWARE ================= */

function auth() {

  var roles = Array.prototype.slice.call(arguments);

  return function (req, res, next) {

    var header = req.headers.authorization || "";

    var token =
      header.indexOf("Bearer ") === 0
        ? header.slice(7)
        : null;

    if (!token) {
      return res.status(401).json({
        Message: "Unauthorized",
      });
    }

    try {

      var payload = jwt.verify(
        token,
        process.env.SECRET_KEY,
        { algorithms: ["HS256"] }
      );

      if (
        roles.length &&
        roles.indexOf(payload.role) === -1
      ) {
        return res.status(403).json({
          Message: "Forbidden",
        });
      }

      req.user = payload;
      next();

    } catch (error) {

      return res.status(401).json({
        Message: "Invalid or expired token",
      });
    }
  };
}

router.auth = auth;

// ==========================================
// AUTHENTICATION APIs  (mounted at /auth)
// ==========================================

/* ================= REGISTER ================= */

// POST /auth/register
// API Name : Register
// Purpose  : Creates a pending account and sends a verification OTP to the email.
// Role     : Public (no token required)
router.post(
  "/register",
  registerLimiter,
  validate(registerSchema),
  async function (req, res) {

    try {

      var input = req.body;

      var existingUser = await users.findOne({
        email: input.email,
      });

      if (existingUser) {
        return res.status(409).json({
          Message: "Email already registered",
        });
      }

      var hashedpassword = await bcrypt.hash(
        input.password,
        BCRYPT_COST
      );

      var doc = {

        name: input.name,
        email: input.email,
        password: hashedpassword,

        role: "Attendee",
        requestedRole: input.role,

        status: "pending",

        pendingExpiresAt: new Date(
          Date.now() + 24 * 60 * 60 * 1000
        ),

        emailVerified: false,
        termsAccepted: true,
        termsAcceptedAt: new Date(),

        failedAttempts: 0,
        lockUntil: null,
        createdAt: new Date(),
      };

      if (input.role === "Exhibitor") {
        doc.companyName = input.companyName;
      }

      var result = await users.insertOne(doc);

      doc._id = result.insertedId;

      var emailSent = await sendOtp(doc, "verify");

      return res.status(201).json({

        Message: emailSent
          ? "Registered successfully. OTP sent to your email. Verify it to activate your account."
          : "Registered successfully, but the OTP email could not be sent. Please try the resend OTP API after a short wait.",

        Status: "pending",
        RequestedRole: input.role,
        EmailSent: emailSent,
      });

    } catch (error) {

      if (
        error &&
        error.code === 11000 &&
        error.keyPattern &&
        error.keyPattern.email
      ) {
        return res.status(409).json({
          Message: "Email already registered",
        });
      }

      return serverError(res, error);
    }
  }
);

/* ================= VERIFY OTP ================= */

// POST /auth/verify-otp
// API Name : Verify OTP (email verification)
// Purpose  : Verifies the registration OTP, activates the account and
//            creates an Exhibitor request if the user registered as Exhibitor.
// Role     : Public (no token required)
router.post(
  "/verify-otp",
  otpCheckLimiter,
  validate(verifyOtpSchema),
  async function (req, res) {

    try {

      var pendingUser = await users.findOne({
        email: req.body.email,
        status: "pending",
      });

      if (!pendingUser) {
        return res.status(404).json({
          Message: "Pending account not found or already verified",
        });
      }

      var ok = await checkOtp(
        req.body.email,
        "verify",
        req.body.otp
      );

      if (!ok) {
        return res.status(400).json({
          Message: "Invalid or expired OTP",
        });
      }

      var result = await users.findOneAndUpdate(
        {
          email: req.body.email,
          status: "pending",
        },
        {
          $set: {
            status: "active",
            emailVerified: true,
            verifiedAt: new Date(),
          },
          $unset: {
            pendingExpiresAt: "",
          },
        },
        {
          returnDocument: "after",
        }
      );

      var user =
        result && result.value !== undefined
          ? result.value
          : result;

      if (!user) {
        return res.status(404).json({
          Message: "Account could not be verified",
        });
      }

      var exhibitorPending = false;

      if (
        user.requestedRole === "Exhibitor" &&
        user.companyName
      ) {

        var exists = await exhibitorReqs.findOne({
          userId: user._id,
          status: "pending",
        });

        if (!exists) {

          await exhibitorReqs.insertOne({
            userId: user._id,
            companyName: user.companyName,
            status: "pending",
            createdAt: new Date(),
          });
        }

        exhibitorPending = true;
      }

      return res.json({

        Message: exhibitorPending
          ? "Email verified. You can login now. Your exhibitor request is waiting for admin approval."
          : "Email verified. You can login now.",

        Status: "active",
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

/* ================= RESEND OTP ================= */

// POST /auth/resend-otp
// API Name : Resend OTP
// Purpose  : Sends a new verification OTP to a pending (unverified) account.
// Role     : Public (no token required)
router.post(
  "/resend-otp",
  otpSendLimiter,
  validate(emailOnlySchema),
  async function (req, res) {

    try {

      var user = await users.findOne({
        email: req.body.email,
      });

      if (user && user.status === "pending") {
        await sendOtp(user, "verify");
      }

      return res.json({
        Message: "If that account needs verification, an OTP has been sent or can be requested later.",
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

/* ================= LOGIN ================= */

// POST /auth/login
// API Name : Login
// Purpose  : Validates credentials, returns the JWT access token and sets the refresh cookie.
// Role     : Public (no token required)
router.post(
  "/login",
  loginLimiter,
  validate(loginSchema),
  async function (req, res) {

    try {

      var input = req.body;

      var invalid = function () {
        return res.status(401).json({
          Message: "Wrong Credentials!",
        });
      };

      var user = await users.findOne({
        email: input.email,
      });

      if (!user) {
        await bcrypt.compare(input.password, DUMMY_HASH);
        return invalid();
      }

      if (
        user.lockUntil &&
        user.lockUntil > new Date()
      ) {
        return res.status(423).json({
          Message: "Account temporarily locked. Try again later.",
        });
      }

      var passmatched = await bcrypt.compare(
        input.password,
        user.password
      );

      if (!passmatched) {

        var attempts = (user.failedAttempts || 0) + 1;

        var set =
          attempts >= MAX_ATTEMPTS
            ? {
                failedAttempts: 0,
                lockUntil: new Date(
                  Date.now() + LOCK_MINUTES * 60 * 1000
                ),
              }
            : {
                failedAttempts: attempts,
              };

        await users.updateOne(
          { _id: user._id },
          { $set: set }
        );

        return invalid();
      }

      if (user.status === "pending") {

        var sent = await sendOtp(user, "verify");

        return res.status(403).json({

          Message: sent
            ? "Email not verified. OTP sent to your email."
            : "Email not verified. Please wait before requesting another OTP.",

          Status: "pending",
        });
      }

      if (user.status !== "active") {
        return res.status(403).json({
          Message: "Account not active",
          Status: user.status,
        });
      }

      await users.updateOne(
        { _id: user._id },
        {
          $set: {
            failedAttempts: 0,
            lockUntil: null,
            lastLoginAt: new Date(),
          },
        }
      );

      var token = await startSession(user, res);

      await safeEmail(
        user.email,
        "Account Logged In",
        "Dear User! Your account was logged in recently. If this was not you, reset your password."
      );

      return res.json({

        Message:
          user.role === "Admin"
            ? "Login Successful Admin!"
            : "Login Successful User!",

        Role: user.role,
        Status: user.status,
        Token: token,
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

/* ================= REFRESH TOKEN ================= */

// POST /auth/refresh
// API Name : Refresh Token
// Purpose  : Rotates the refresh-token cookie and returns a new JWT access token.
// Role     : Public (needs the refreshToken cookie, no Bearer token)
router.post("/refresh", async function (req, res) {

  try {

    var raw =
      req.cookies && req.cookies.refreshToken;

    if (
      typeof raw !== "string" ||
      raw.length !== 96
    ) {
      return res.status(401).json({
        Message: "Unauthorized",
      });
    }

    var doc = await refreshTokens.findOne({
      tokenHash: sha256(raw),
    });

    if (
      !doc ||
      doc.expiresAt < new Date()
    ) {
      return res.status(401).json({
        Message: "Session expired",
      });
    }

    var deleted = await refreshTokens.deleteOne({
      _id: doc._id,
    });

    if (deleted.deletedCount !== 1) {
      return res.status(401).json({
        Message: "Session expired",
      });
    }

    var user = await users.findOne({
      _id: doc.userId,
    });

    if (!user || user.status !== "active") {
      return res.status(401).json({
        Message: "Unauthorized",
      });
    }

    var token = await startSession(user, res);

    return res.json({
      Message: "Access token refreshed successfully.",
      Role: user.role,
      Status: user.status,
      Token: token,
    });

  } catch (error) {
    return serverError(res, error);
  }
});

/* ================= LOGOUT ================= */

// POST /auth/logout
// API Name : Logout
// Purpose  : Deletes the current refresh token and clears the cookie.
// Role     : Public (uses the refreshToken cookie)
router.post("/logout", async function (req, res) {

  try {

    var raw =
      req.cookies && req.cookies.refreshToken;

    if (typeof raw === "string") {

      await refreshTokens.deleteOne({
        tokenHash: sha256(raw),
      });
    }

    res.clearCookie("refreshToken", {
      path: "/",
      httpOnly: true,
      secure: isProd,
      sameSite: "strict",
    });

    return res.json({
      Message: "Logged out",
    });

  } catch (error) {
    return serverError(res, error);
  }
});

/* ================= LOGOUT ALL ================= */


// POST /auth/logout-all
// API Name : Logout From All Devices
// Purpose  : Deletes every refresh token of the user (all devices).
// Role     : Logged-in user (identified by the refreshToken cookie)
router.post(
  "/logout-all",
  async function (req, res) {
    try {
      var refreshToken = req.cookies?.refreshToken;

      if (!refreshToken) {
        return res.status(401).json({
          Message: "Please login first",
        });
      }

      var tokenHash = sha256(refreshToken);

      var session = await refreshTokens.findOne({
        tokenHash: tokenHash,
        expiresAt: { $gt: new Date() },
      });

      if (!session) {
        return res.status(401).json({
          Message: "Invalid or expired session",
        });
      }

      await refreshTokens.deleteMany({
        userId: session.userId,
      });

      res.clearCookie("refreshToken", {
        path: "/",
        httpOnly: true,
        secure: isProd,
        sameSite: "strict",
      });

      return res.json({
        Message: "Successfully logged out from all devices",
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

// router.post(
//   "/logout-all",
//   auth(),
//   async function (req, res) {

//     try {

//       await refreshTokens.deleteMany({
//         userId: new ObjectId(req.user.id),
//       });

//       res.clearCookie("refreshToken", {
//         path: "/",
//         httpOnly: true,
//         secure: isProd,
//         sameSite: "strict",
//       });

//       return res.json({
//         Message: "Logged out from all devices",
//       });

//     } catch (error) {
//       return serverError(res, error);
//     }
//   }
// );

/* ================= FORGOT PASSWORD ================= */

// POST /auth/forgot-password
// API Name : Forgot Password
// Purpose  : Sends a password-reset OTP to a registered email.
// Role     : Public (no token required)
router.post(
  "/forgot-password",
  otpSendLimiter,
  validate(emailOnlySchema),
  async function (req, res) {
    try {

      var user = await users.findOne({
        email: req.body.email,
      });

      // Check whether user exists
      if (!user) {
        return res.status(404).json({
          Message: "This email is not registered",
        });
      }

      // Send password reset OTP
      var emailSent = await sendOtp(user, "reset");

      if (!emailSent) {
        return res.status(429).json({
          Message: "OTP could not be sent. Please try again later.",
        });
      }

      return res.status(200).json({
        Message: "Password reset OTP sent successfully",
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);


// router.post(
//   "/forgot-password",
//   otpSendLimiter,
//   validate(emailOnlySchema),
//   async function (req, res) {

//     try {

//       var user = await users.findOne({
//         email: req.body.email,
//       });

//       if (user) {
//         await sendOtp(user, "reset");
//       }

//       return res.json({
//         Message: "If that email exists, an OTP has been sent",
//       });

//     } catch (error) {
//       return serverError(res, error);
//     }
//   }
// );

/* ================= RESET PASSWORD ================= */

// POST /auth/reset-password
// API Name : Reset Password
// Purpose  : Verifies the reset OTP and sets a new password.
// Role     : Public (no token required)
router.post(
  "/reset-password",
  otpCheckLimiter,
  validate(resetSchema),
  async function (req, res) {

    try {

      var user = await users.findOne({
        email: req.body.email,
      });

      if (!user) {
        return res.status(400).json({
          Message: "Invalid or expired OTP",
        });
      }

      var ok = await checkOtp(
        req.body.email,
        "reset",
        req.body.otp
      );

      if (!ok) {
        return res.status(400).json({
          Message: "Invalid or expired OTP",
        });
      }

      var hashedpassword = await bcrypt.hash(
        req.body.password,
        BCRYPT_COST
      );

      await users.updateOne(
        { _id: user._id },
        {
          $set: {
            password: hashedpassword,
            failedAttempts: 0,
            lockUntil: null,
            passwordChangedAt: new Date(),
          },
        }
      );

      await refreshTokens.deleteMany({
        userId: user._id,
      });

      await safeEmail(
        user.email,
        "Password Changed",
        "Your password was changed. If this was not you, contact support immediately."
      );

      return res.json({
        Message: "Password updated",
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

// ==========================================
// PROFILE APIs  (mounted at /auth)
// ==========================================

/* ================= MY PROFILE ================= */

// GET /auth/myprofile
// API Name : My Profile
// Purpose  : Returns the logged-in user's profile (password is never returned).
// Role     : Any logged-in user (Admin / Organizer / Exhibitor / Attendee) - Bearer token
router.get("/myprofile", auth(), async function (req, res) {

  try {

    var user = await users.findOne(
      {
        _id: new ObjectId(req.user.id),
      },
      {
        projection: {
          password: 0,
          failedAttempts: 0,
          lockUntil: 0,
        },
      }
    );

    if (!user) {
      return res.status(404).json({
        Message: "No User Found",
      });
    }

    return res.json(user);

  } catch (error) {
    return serverError(res, error);
  }
});

/* ================= UPDATE MY ACCOUNT ================= */


// PUT /auth/update-profile
// API Name : Update Profile
// Purpose  : Updates name, email (OTP verification required) and/or password.
// Role     : Any logged-in user - Bearer token
router.put(
  "/update-profile",
  auth(),
  async function (req, res) {
    try {

      var userId = new ObjectId(req.user.id);
      var body = req.body || {};  

      // Allowed fields
      var allowedFields = ["name", "email", "password"];

      var invalidFields = Object.keys(body).filter(
        function (field) {
          return !allowedFields.includes(field);
        }
      );

      if (invalidFields.length > 0) {
        return res.status(400).json({
          Message: "Invalid fields provided",
          Fields: invalidFields,
        });
      }

      var user = await users.findOne({
        _id: userId,
      });

      if (!user) {
        return res.status(404).json({
          Message: "No User Found",
        });
      }

      var updateData = {};
      var emailChanged = false;
      var passwordChanged = false;
      var newEmail = null;

      // ================= NAME =================

      if (body.name !== undefined) {

        if (
          typeof body.name !== "string" ||
          body.name.trim().length < 2 ||
          body.name.trim().length > 60 ||
          !/^[\p{L}\p{N} .'-]+$/u.test(body.name.trim())
        ) {
          return res.status(400).json({
            Message: "Name must be 2 to 60 characters",
          });
        }

        if (body.name.trim() !== user.name) {
          updateData.name = body.name.trim();
        }
      }

      // ================= EMAIL =================

      if (body.email !== undefined) {

        var emailResult = emailField.safeParse(body.email);

        if (!emailResult.success) {
          return res.status(400).json({
            Message: "Please enter a valid email address",
          });
        }

        newEmail = emailResult.data;

        if (newEmail !== user.email) {

          var existingEmail = await users.findOne({
            email: newEmail,
            _id: { $ne: userId },
          });

          if (existingEmail) {
            return res.status(409).json({
              Message: "This email is already registered",
            });
          }

          emailChanged = true;
        }
      }

      // ================= PASSWORD =================

      if (body.password !== undefined) {

        var passwordResult = passwordField.safeParse(
          body.password
        );

        if (!passwordResult.success) {
          return res.status(400).json({
            Message: "Password validation failed",
            Errors: passwordResult.error.issues.map(
              function (issue) {
                return issue.message;
              }
            ),
          });
        }

        var hashedPassword = await bcrypt.hash(
          passwordResult.data,
          BCRYPT_COST
        );

        updateData.password = hashedPassword;
        updateData.passwordChangedAt = new Date();
        updateData.failedAttempts = 0;
        updateData.lockUntil = null;

        passwordChanged = true;
      }

      // ================= CHECK CHANGES =================

      if (
        Object.keys(updateData).length === 0 &&
        !emailChanged
      ) {
        return res.status(400).json({
          Message: "No changes provided",
        });
      }

      // ================= SEND EMAIL OTP =================

      if (emailChanged) {

        var otpUser = {
          ...user,
          email: newEmail,
        };

        var emailSent = await sendOtp(
          otpUser,
          "change-email"
        );

        if (!emailSent) {
          return res.status(429).json({
            Message: "OTP could not be sent. Please try again later.",
          });
        }

        // Store new email temporarily.
        // Original email remains unchanged until OTP verification.
        updateData.pendingEmail = newEmail;
      }

      updateData.updatedAt = new Date();

      // ================= UPDATE DATABASE =================

      await users.updateOne(
        { _id: userId },
        {
          $set: updateData,
        }
      );

      // ================= PASSWORD SECURITY =================

      if (passwordChanged) {

        await refreshTokens.deleteMany({
          userId: userId,
        });

        res.clearCookie("refreshToken", {
          path: "/",
          httpOnly: true,
          secure: isProd,
          sameSite: "strict",
        });
      }

      // ================= GET UPDATED PROFILE =================

      var updatedUser = await users.findOne(
        { _id: userId },
        {
          projection: {
            password: 0,
            failedAttempts: 0,
            lockUntil: 0,
          },
        }
      );

      return res.status(200).json({

        Message: emailChanged
          ? "Profile updated. OTP sent to your new email. Verify it to complete the email change."
          : "Profile updated successfully",

        EmailVerificationRequired: emailChanged,
        PasswordChanged: passwordChanged,

        User: updatedUser,

      });

    } catch (error) {

      if (error && error.code === 11000) {
        return res.status(409).json({
          Message: "This email is already registered",
        });
      }

      return serverError(res, error);
    }
  }
);


/* ================= VERIFY EMAIL CHANGE ================= */

// POST /auth/verify-email-change
// API Name : Verify Email Change
// Purpose  : Verifies the OTP sent to the NEW email and completes the email change.
// Role     : Any logged-in user - Bearer token
router.post(
  "/verify-email-change",
  auth(),
  otpCheckLimiter,
  validate(verifyOtpSchema),
  async function (req, res) {
    try {
      var userId = new ObjectId(req.user.id);
      var newEmail = req.body.email;

      // Find logged-in user with the requested pending email
      var user = await users.findOne({
        _id: userId,
        pendingEmail: newEmail
      });

      if (!user) {
        return res.status(404).json({
          Message: "Email change request not found"
        });
      }

      // Check whether another account already uses this email
      var existingEmail = await users.findOne({
        email: newEmail,
        _id: { $ne: userId }
      });

      if (existingEmail) {
        return res.status(409).json({
          Message: "This email is already registered"
        });
      }

      // Verify OTP generated for change-email purpose
      var verified = await checkOtp(
        newEmail,
        "change-email",
        req.body.otp
      );

      if (!verified) {
        return res.status(400).json({
          Message: "Invalid or expired OTP"
        });
      }

      // Update original email after successful OTP verification
      var result = await users.updateOne(
        {
          _id: userId,
          pendingEmail: newEmail
        },
        {
          $set: {
            email: newEmail,
            emailVerified: true,
            verifiedAt: new Date(),
            updatedAt: new Date()
          },
          $unset: {
            pendingEmail: ""
          }
        }
      );

      if (result.modifiedCount !== 1) {
        return res.status(400).json({
          Message: "Email could not be updated"
        });
      }

      return res.status(200).json({
        Message: "Email updated and verified successfully",
        Email: newEmail
      });

    } catch (error) {
      if (error && error.code === 11000) {
        return res.status(409).json({
          Message: "This email is already registered"
        });
      }

      return serverError(res, error);
    }
  }
);

/* ============ RESEND EMAIL CHANGE OTP ============ */

// POST /auth/resend-email-change-otp
// API Name : Resend Email Change OTP
// Purpose  : Sends a new OTP to the pending new email address.
// Role     : Any logged-in user - Bearer token
router.post("/resend-email-change-otp", auth(), async function (req, res) {
  try {
    var newEmail = req.body.email;

    if (!newEmail) {
      return res.status(400).json({
        Message: "Email is required"
      });
    }

    var user = await users.findOne({
      _id: new ObjectId(req.user.id),
      pendingEmail: newEmail
    });

    if (!user) {
      return res.status(404).json({
        Message: "Pending email change request not found"
      });
    }

    var sent = await sendOtp(
      { ...user, email: newEmail },
      "change-email"
    );

    if (!sent) {
      return res.status(429).json({
        Message: "Please wait before requesting another OTP"
      });
    }

    return res.status(200).json({
      Message: "New email verification OTP sent successfully"
    });

  } catch (error) {
    return serverError(res, error);
  }
});

/* ================= DELETE MY ACCOUNT ================= */

// DELETE /auth/delete-profile
// API Name : Delete My Account
// Purpose  : Deletes the logged-in user's own account after password confirmation.
// Role     : Any logged-in user except Admin - Bearer token
router.delete(
  "/delete-profile",
  auth(),
  deleteMeLimiter,
  validate(deleteMeSchema),
  async function (req, res) {

    try {

      var uid = new ObjectId(req.user.id);

      var user = await users.findOne({
        _id: uid,
      });

      if (!user) {
        return res.status(404).json({
          Message: "No User Found",
        });
      }

      if (user.role === "Admin") {
        return res.status(403).json({
          Message: "Admin account cannot be self-deleted",
        });
      }

      var ok = await bcrypt.compare(
        req.body.password,
        user.password
      );

      if (!ok) {
        return res.status(401).json({
          Message: "Wrong Credentials!",
        });
      }

      await users.deleteOne({ _id: uid });

      await refreshTokens.deleteMany({
        userId: uid,
      });

      await otps.deleteMany({
        email: user.email,
      });

      await exhibitorReqs.deleteMany({
        userId: uid,
      });

      res.clearCookie("refreshToken", {
        path: "/",
        httpOnly: true,
        secure: isProd,
        sameSite: "strict",
      });

      await safeEmail(
        user.email,
        "Account Deleted",
        "Your account has been deleted. If this was not you, contact support immediately."
      );

      return res.json({
        Message: "Account deleted",
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

// ==========================================
// EXHIBITOR ONBOARDING APIs  (mounted at /auth)
// ==========================================

/* ================= EXHIBITOR FLOW ================= */

// Apply to become an Exhibitor.

// POST /auth/apply-exhibitor
// API Name : Apply To Become Exhibitor
// Purpose  : Submits an Exhibitor request (reviewed by Organizer/Admin).
// Role     : Any logged-in active user - Bearer token
router.post(
  "/apply-exhibitor",
  auth(),
  validate(applySchema),
  async function (req, res) {

    try {

      var uid = new ObjectId(req.user.id);

      var user = await users.findOne({
        _id: uid,
      });

      if (!user || user.status !== "active") {
        return res.status(403).json({
          Message: "Forbidden",
        });
      }

      if (user.role === "Exhibitor") {
        return res.status(400).json({
          Message: "Already an Exhibitor",
        });
      }

      var exists = await exhibitorReqs.findOne({
        userId: uid,
        status: "pending",
      });

      if (exists) {
        return res.status(409).json({
          Message: "Request already pending",
        });
      }

      await exhibitorReqs.insertOne({
        userId: uid,
        companyName: req.body.companyName,
        status: "pending",
        createdAt: new Date(),
      });

      return res.status(201).json({
        Message: "Request submitted",
        Status: "pending",
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

// Check own Exhibitor request status.

// GET /auth/exhibitor-status
// API Name : My Exhibitor Request Status
// Purpose  : Returns the status (none / pending / approved / rejected) of the user's latest Exhibitor request.
// Role     : Any logged-in user - Bearer token
router.get(
  "/exhibitor-status",
  auth(),
  async function (req, res) {

    try {

      var result = await exhibitorReqs.findOne(
        {
          userId: new ObjectId(req.user.id),
        },
        {
          sort: { createdAt: -1 },
        }
      );

      return res.json({
        Status: result ? result.status : "none",
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

// ==========================================================
// NOTE: Organizer / Admin APIs were moved to Organizer.js
// (exhibitor-requests, exhibitor-requests-approve/reject,
// exhibitors-role-change, dashboard, admin, users block/unblock,
// delete user). They are now served under /organizer/...
// ==========================================================

/* ================= EXPORT ================= */

module.exports = router;


//Purani APIs hai 

// var express = require("express");
// var bcrypt = require("bcryptjs");
// var jwt = require("jsonwebtoken");
// var crypto = require("crypto");
// var rateLimit = require("express-rate-limit");
// var { z } = require("zod");
// var { MongoClient, ObjectId } = require("mongodb");
// var sendemail = require("../Services/emailservice");

// require("dotenv").config();

// var router = express.Router();

// /* ================= CONFIG ================= */

// var ACCESS_TTL = "5m";
// var REFRESH_DAYS = 7;
// var MAX_ATTEMPTS = 5;
// var LOCK_MINUTES = 15;
// var BCRYPT_COST = 12;

// var OTP_MINUTES = 10;
// var OTP_MAX_ATTEMPTS = 5;
// var OTP_COOLDOWN_SEC = 60;
// var OTP_MAX_SENDS = 5;

// var isProd = process.env.NODE_ENV === "production";

// /* ================= DATABASE ================= */

// // Database name is managed through .env

// if (!process.env.MONGO_URL) {
//   throw new Error("MONGO_URL is missing from .env file");
// }

// if (!process.env.DATABASE_NAME) {
//   throw new Error("DATABASE_NAME is missing from .env file");
// }

// if (!process.env.SECRET_KEY) {
//   throw new Error("SECRET_KEY is missing from .env file");
// }

// var DB_NAME = process.env.DATABASE_NAME.trim();

// if (DB_NAME !== "EventSphereManagement") {
//   throw new Error(
//     "Incorrect database name. Expected EventSphereManagement but received: " + DB_NAME
//   );
// }

// var mongoserver = new MongoClient(process.env.MONGO_URL, {
//   maxPoolSize: 50,
// });

// // Explicit database selection
// var db = mongoserver.db(DB_NAME);

// // Collections
// var users = db.collection("users");
// var refreshTokens = db.collection("refresh_tokens");
// var otps = db.collection("otps");
// var exhibitorReqs = db.collection("exhibitor_requests");

// /* ================= DATABASE INITIALIZATION ================= */

// var ready = (async function () {

//   await mongoserver.connect();

//   console.log("MongoDB Connected Successfully!");
//   console.log("Selected Database:", db.databaseName);

//   await users.createIndex(
//     { email: 1 },
//     { unique: true }
//   );

//   await refreshTokens.createIndex({ tokenHash: 1 });
//   await refreshTokens.createIndex({ userId: 1 });

//   await refreshTokens.createIndex(
//     { expiresAt: 1 },
//     { expireAfterSeconds: 0 }
//   );

//   await otps.createIndex(
//     { email: 1, purpose: 1 },
//     { unique: true }
//   );

//   await otps.createIndex(
//     { purgeAt: 1 },
//     { expireAfterSeconds: 0 }
//   );

//   await exhibitorReqs.createIndex({
//     userId: 1,
//     status: 1,
//   });

//   // IMPORTANT:
//   // Do not create a TTL index on pendingExpiresAt.
//   // A TTL index would delete the entire user document.

//   // Existing users without status become active.
//   await users.updateMany(
//     { status: { $exists: false } },
//     {
//       $set: {
//         status: "active",
//         emailVerified: true,
//       },
//     }
//   );

//   console.log("Database indexes created successfully");

// })();

// ready.catch(function (error) {
//   console.error("Database initialization failed:", error);
//   process.exit(1);
// });

// // Wait for database before processing requests.
// router.use(async function (req, res, next) {
//   try {
//     await ready;
//     next();
//   } catch (error) {
//     return res.status(503).json({
//       Message: "Service unavailable",
//     });
//   }
// });

// /* ================= HELPERS ================= */

// var sha256 = function (value) {
//   return crypto
//     .createHash("sha256")
//     .update(value)
//     .digest("hex");
// };

// var randomToken = function () {
//   return crypto.randomBytes(48).toString("hex");
// };

// var DUMMY_HASH = bcrypt.hashSync(
//   "dummy-password-for-timing",
//   BCRYPT_COST
// );

// // Safely send email without crashing the API.
// var safeEmail = async function (to, subject, body) {
//   try {
//     await sendemail(to, subject, body);
//     return true;
//   } catch (error) {
//     console.error("Email sending failed:", error.message);
//     return false;
//   }
// };

// var serverError = function (res, error) {
//   console.error(error);

//   return res.status(500).json({
//     Message: "Something went wrong",
//   });
// };

// /* ================= JWT ================= */

// var signAccess = function (user) {
//   return jwt.sign(
//     {
//       id: user._id.toString(),
//       role: user.role,
//     },
//     process.env.SECRET_KEY,
//     {
//       expiresIn: ACCESS_TTL,
//       algorithm: "HS256",
//     }
//   );
// };

// var cookieOptions = {
//   httpOnly: true,
//   secure: isProd,
//   sameSite: "strict",
//   maxAge: REFRESH_DAYS * 24 * 60 * 60 * 1000,
//   path: "/",
// };

// async function startSession(user, res) {

//   var raw = randomToken();

//   await refreshTokens.insertOne({
//     userId: user._id,
//     tokenHash: sha256(raw),
//     expiresAt: new Date(
//       Date.now() + REFRESH_DAYS * 24 * 60 * 60 * 1000
//     ),
//     createdAt: new Date(),
//   });

//   res.cookie("refreshToken", raw, cookieOptions);

//   return signAccess(user);
// }

// /* ================= OTP HELPERS ================= */

// // purpose: verify or reset

// var hashOtp = function (email, purpose, otp) {
//   return crypto
//     .createHmac("sha256", process.env.SECRET_KEY)
//     .update(email + ":" + purpose + ":" + otp)
//     .digest("hex");
// };

// async function sendOtp(user, purpose) {

//   var now = new Date();

//   var old = await otps.findOne({
//     email: user.email,
//     purpose: purpose,
//   });

//   var sends = 0;
//   var windowStart = now;

//   if (old) {

//     if (
//       now - old.createdAt <
//       OTP_COOLDOWN_SEC * 1000
//     ) {
//       return false;
//     }

//     if (
//       now - old.windowStart <
//       60 * 60 * 1000
//     ) {

//       if (old.sends >= OTP_MAX_SENDS) {
//         return false;
//       }

//       sends = old.sends;
//       windowStart = old.windowStart;
//     }
//   }

//   var otp = String(
//     crypto.randomInt(100000, 1000000)
//   );

//   var expiresAt = new Date(
//     now.getTime() + OTP_MINUTES * 60 * 1000
//   );

//   var purgeAt = new Date(
//     Math.max(
//       expiresAt.getTime(),
//       windowStart.getTime() + 60 * 60 * 1000
//     )
//   );

//   try {

//     await otps.updateOne(
//       {
//         email: user.email,
//         purpose: purpose,
//       },
//       {
//         $set: {
//           otpHash: hashOtp(
//             user.email,
//             purpose,
//             otp
//           ),
//           attempts: 0,
//           createdAt: now,
//           expiresAt: expiresAt,
//           windowStart: windowStart,
//           sends: sends + 1,
//           purgeAt: purgeAt,
//         },
//       },
//       { upsert: true }
//     );

//   } catch (error) {

//     if (error && error.code === 11000) {
//       return false;
//     }

//     throw error;
//   }

//   if (!isProd) {
//     console.log(
//       "[DEV ONLY] " + purpose + " OTP for " +
//       user.email + ": " + otp
//     );
//   }

// var subject =
//   purpose === "verify"
//     ? "Verify Your Email | EventSphere"
//     : "Password Reset OTP | EventSphere";

// var verifyUrl = "http://localhost:5000/auth/verify-otp";
// var resendUrl = "http://localhost:5000/auth/resend-otp";

// var message = `
// <!DOCTYPE html>
// <html>
// <head>
//   <meta charset="UTF-8">
//   <meta name="viewport" content="width=device-width, initial-scale=1.0">
//   <title>EventSphere Email Verification</title>
// </head>

// <body style="
//   margin: 0;
//   padding: 0;
//   background-color: #f3f4f6;
//   font-family: Arial, Helvetica, sans-serif;
// ">

//   <table width="100%" cellpadding="0" cellspacing="0"
//     style="background-color: #f3f4f6; padding: 35px 15px;">

//     <tr>
//       <td align="center">

//         <table width="600" cellpadding="0" cellspacing="0"
//           style="
//             max-width: 600px;
//             width: 100%;
//             background-color: #ffffff;
//             border-radius: 12px;
//             overflow: hidden;
//           ">

//           <!-- Header -->
//           <tr>
//             <td align="center"
//               style="
//                 background-color: #172554;
//                 padding: 30px 20px;
//                 color: #ffffff;
//               ">

//               <h1 style="
//                 margin: 0;
//                 font-size: 28px;
//                 letter-spacing: 1px;
//               ">
//                 EventSphere
//               </h1>

//               <p style="
//                 margin: 8px 0 0;
//                 color: #bfdbfe;
//                 font-size: 13px;
//               ">
//                 Your Events. Your Experience.
//               </p>

//             </td>
//           </tr>

//           <!-- Main Content -->
//           <tr>
//             <td style="padding: 35px 30px; color: #374151;">

//               <h2 style="
//                 margin-top: 0;
//                 color: #172554;
//                 font-size: 23px;
//               ">
//                 ${purpose === "verify"
//                   ? "Verify Your Email Address"
//                   : "Reset Your Password"}
//               </h2>

//               <p style="font-size: 15px; line-height: 1.7;">
//                 Dear ${user.name || "User"},
//               </p>

//               <p style="font-size: 15px; line-height: 1.7;">
//                 ${purpose === "verify"
//                   ? "Thank you for registering with EventSphere! To complete your registration, please verify your email address using the OTP below."
//                   : "We received a request to reset your EventSphere account password. Use the OTP below to continue."}
//               </p>

//               <!-- OTP Box -->
//               <table width="100%" cellpadding="0" cellspacing="0">
//                 <tr>
//                   <td align="center"
//                     style="
//                       background-color: #eff6ff;
//                       border: 1px dashed #2563eb;
//                       border-radius: 8px;
//                       padding: 22px;
//                     ">

//                     <p style="
//                       margin: 0 0 10px;
//                       color: #475569;
//                       font-size: 13px;
//                     ">
//                       YOUR ONE-TIME PASSWORD
//                     </p>

//                     <h1 style="
//                       margin: 0;
//                       color: #1d4ed8;
//                       font-size: 34px;
//                       letter-spacing: 8px;
//                     ">
//                       ${otp}
//                     </h1>

//                     <p style="
//                       margin: 12px 0 0;
//                       font-size: 12px;
//                       color: #64748b;
//                     ">
//                       Valid for ${OTP_MINUTES} minutes
//                     </p>

//                   </td>
//                 </tr>
//               </table>

//               <!-- Verify Button -->
//               <div style="text-align: center; margin: 30px 0;">

//                 <a href="${verifyUrl}"
//                   style="
//                     display: inline-block;
//                     background-color: #1d4ed8;
//                     color: #ffffff;
//                     text-decoration: none;
//                     padding: 14px 32px;
//                     border-radius: 6px;
//                     font-size: 15px;
//                     font-weight: bold;
//                   ">
//                   ${purpose === "verify"
//                     ? "Verify Email Address"
//                     : "Open Verification Page"}
//                 </a>

//               </div>

//               <p style="
//                 font-size: 14px;
//                 line-height: 1.7;
//                 color: #64748b;
//                 text-align: center;
//               ">
//                 Didn't receive the OTP or has it expired?
//                 <a href="${resendUrl}"
//                   style="
//                     color: #1d4ed8;
//                     font-weight: bold;
//                     text-decoration: none;
//                   ">
//                   Resend OTP
//                 </a>
//               </p>

//               <hr style="
//                 border: none;
//                 border-top: 1px solid #e5e7eb;
//                 margin: 25px 0;
//               ">

//               <p style="
//                 font-size: 13px;
//                 line-height: 1.7;
//                 color: #64748b;
//               ">
//                 <strong>Security Notice:</strong>
//                 Never share your OTP with anyone. EventSphere
//                 will never ask you to disclose your verification code.
//                 If you did not initiate this request, you can safely
//                 ignore this email.
//               </p>

//             </td>
//           </tr>

//           <!-- Footer -->
//           <tr>
//             <td align="center"
//               style="
//                 background-color: #f8fafc;
//                 padding: 22px;
//                 color: #94a3b8;
//                 font-size: 12px;
//                 line-height: 1.7;
//               ">

//               <p style="margin: 0;">
//                 © ${new Date().getFullYear()} EventSphere Management.
//                 All rights reserved.
//               </p>

//               <p style="margin: 5px 0 0;">
//                 This is an automated email. Please do not reply.
//               </p>

//             </td>
//           </tr>

//         </table>

//       </td>
//     </tr>
//   </table>

// </body>
// </html>
// `;


//   // var subject =
//   //   purpose === "verify"
//   //     ? "Verify your email"
//   //     : "Password Reset OTP";

//   // var message =
//   //   purpose === "verify"
//   //     ? "Dear " + user.name +
//   //       "! Your verification OTP is " + otp +
//   //       ". It is valid for " + OTP_MINUTES +
//   //       " minutes. Do not share it with anyone."
//   //     : "Your password reset OTP is " + otp +
//   //       ". It is valid for " + OTP_MINUTES +
//   //       " minutes. If you did not request this, ignore this email.";

//   var emailSent = await safeEmail(
//     user.email,
//     subject,
//     message
//   );

//   return emailSent;
// }

// // Verify OTP. A correct OTP can only be used once.

// async function checkOtp(email, purpose, otp) {

//   var result = await otps.findOneAndUpdate(
//     {
//       email: email,
//       purpose: purpose,
//       expiresAt: { $gt: new Date() },
//       attempts: { $lt: OTP_MAX_ATTEMPTS },
//     },
//     {
//       $inc: { attempts: 1 },
//     },
//     {
//       returnDocument: "after",
//     }
//   );

//   var doc =
//     result && result.value !== undefined
//       ? result.value
//       : result;

//   if (!doc) {
//     return false;
//   }

//   var a = Buffer.from(doc.otpHash, "hex");

//   var b = Buffer.from(
//     hashOtp(email, purpose, otp),
//     "hex"
//   );

//   if (
//     a.length !== b.length ||
//     !crypto.timingSafeEqual(a, b)
//   ) {
//     return false;
//   }

//   var deleted = await otps.deleteOne({
//     _id: doc._id,
//   });

//   return deleted.deletedCount === 1;
// }

// /* ================= VALIDATION ================= */

// var emailField = z
//   .string()
//   .trim()
//   .toLowerCase()
//   .email()
//   .max(100);

// var otpField = z
//   .coerce
//   .string()
//   .trim()
//   .regex(/^\d{6}$/, "OTP must be 6 digits");

// var passwordField = z
//   .string()
//   .min(8, "Password min 8 characters")
//   .max(72, "Password max 72 characters")
//   .regex(/[a-z]/, "Password needs a lowercase letter")
//   .regex(/[A-Z]/, "Password needs an uppercase letter")
//   .regex(/[0-9]/, "Password needs a number")
//   .regex(
//     /[^A-Za-z0-9]/,
//     "Password needs a special character"
//   );

// var registerSchema = z.object({

//   name: z
//     .string()
//     .trim()
//     .min(2)
//     .max(60)
//     .regex(
//       /^[\p{L}\p{N} .'-]+$/u,
//       "Invalid characters in name"
//     ),

//   email: emailField,
//   password: passwordField,

//   role: z
//     .enum(["Attendee", "Exhibitor"])
//     .default("Attendee"),

//   companyName: z
//     .string()
//     .trim()
//     .min(2)
//     .max(100)
//     .optional(),

//   termsAccepted: z
//     .boolean()
//     .refine(
//       function (value) {
//         return value === true;
//       },
//       "You must accept the terms and conditions"
//     ),

// })
// .strict()
// .refine(
//   function (data) {
//     return (
//       data.role !== "Exhibitor" ||
//       !!data.companyName
//     );
//   },
//   {
//     message: "Company name is required for exhibitors",
//     path: ["companyName"],
//   }
// );

// var loginSchema = z.object({
//   email: emailField,
//   password: z.string().min(1).max(72),
// }).strict();

// var emailOnlySchema = z.object({
//   email: emailField,
// }).strict();

// var verifyOtpSchema = z.object({
//   email: emailField,
//   otp: otpField,
// }).strict();

// var resetSchema = z.object({
//   email: emailField,
//   otp: otpField,
//   password: passwordField,
// }).strict();

// var applySchema = z.object({
//   companyName: z.string().trim().min(2).max(100),
// }).strict();

// var deleteMeSchema = z.object({
//   password: z.string().min(1).max(72),
// }).strict();

// var validate = function (schema) {

//   return function (req, res, next) {

//     var result = schema.safeParse(req.body);

//     if (!result.success) {

//       return res.status(400).json({
//         Message: "Validation failed",
//         Errors: result.error.issues.map(function (issue) {
//           return issue.message;
//         }),
//       });
//     }

//     req.body = result.data;
//     next();
//   };
// };

// /* ================= RATE LIMITS ================= */

// var limiter = function (minutes, max) {

//   return rateLimit({
//     windowMs: minutes * 60 * 1000,
//     max: max,
//     standardHeaders: true,
//     legacyHeaders: false,
//     message: {
//       Message: "Too many requests, please try again later",
//     },
//   });
// };

// var loginLimiter = limiter(15, 10);
// var registerLimiter = limiter(60, 10);
// var otpSendLimiter = limiter(60, 5);
// var otpCheckLimiter = limiter(15, 10);
// var deleteMeLimiter = limiter(15, 5);

// /* ================= AUTH MIDDLEWARE ================= */

// function auth() {

//   var roles = Array.prototype.slice.call(arguments);

//   return function (req, res, next) {

//     var header = req.headers.authorization || "";

//     var token =
//       header.indexOf("Bearer ") === 0
//         ? header.slice(7)
//         : null;

//     if (!token) {
//       return res.status(401).json({
//         Message: "Unauthorized",
//       });
//     }

//     try {

//       var payload = jwt.verify(
//         token,
//         process.env.SECRET_KEY,
//         { algorithms: ["HS256"] }
//       );

//       if (
//         roles.length &&
//         roles.indexOf(payload.role) === -1
//       ) {
//         return res.status(403).json({
//           Message: "Forbidden",
//         });
//       }

//       req.user = payload;
//       next();

//     } catch (error) {

//       return res.status(401).json({
//         Message: "Invalid or expired token",
//       });
//     }
//   };
// }

// router.auth = auth;

// /* ================= REGISTER ================= */

// router.post(
//   "/register",
//   registerLimiter,
//   validate(registerSchema),
//   async function (req, res) {

//     try {

//       var input = req.body;

//       var existingUser = await users.findOne({
//         email: input.email,
//       });

//       if (existingUser) {
//         return res.status(409).json({
//           Message: "Email already registered",
//         });
//       }

//       var hashedpassword = await bcrypt.hash(
//         input.password,
//         BCRYPT_COST
//       );

//       var doc = {

//         name: input.name,
//         email: input.email,
//         password: hashedpassword,

//         role: "Attendee",
//         requestedRole: input.role,

//         status: "pending",

//         pendingExpiresAt: new Date(
//           Date.now() + 24 * 60 * 60 * 1000
//         ),

//         emailVerified: false,
//         termsAccepted: true,
//         termsAcceptedAt: new Date(),

//         failedAttempts: 0,
//         lockUntil: null,
//         createdAt: new Date(),
//       };

//       if (input.role === "Exhibitor") {
//         doc.companyName = input.companyName;
//       }

//       var result = await users.insertOne(doc);

//       doc._id = result.insertedId;

//       var emailSent = await sendOtp(doc, "verify");

//       return res.status(201).json({

//         Message: emailSent
//           ? "Registered successfully. OTP sent to your email. Verify it to activate your account."
//           : "Registered successfully, but the OTP email could not be sent. Please try the resend OTP API after a short wait.",

//         Status: "pending",
//         RequestedRole: input.role,
//         EmailSent: emailSent,
//       });

//     } catch (error) {

//       if (
//         error &&
//         error.code === 11000 &&
//         error.keyPattern &&
//         error.keyPattern.email
//       ) {
//         return res.status(409).json({
//           Message: "Email already registered",
//         });
//       }

//       return serverError(res, error);
//     }
//   }
// );

// /* ================= VERIFY OTP ================= */

// router.post(
//   "/verify-otp",
//   otpCheckLimiter,
//   validate(verifyOtpSchema),
//   async function (req, res) {

//     try {

//       var pendingUser = await users.findOne({
//         email: req.body.email,
//         status: "pending",
//       });

//       if (!pendingUser) {
//         return res.status(404).json({
//           Message: "Pending account not found or already verified",
//         });
//       }

//       var ok = await checkOtp(
//         req.body.email,
//         "verify",
//         req.body.otp
//       );

//       if (!ok) {
//         return res.status(400).json({
//           Message: "Invalid or expired OTP",
//         });
//       }

//       var result = await users.findOneAndUpdate(
//         {
//           email: req.body.email,
//           status: "pending",
//         },
//         {
//           $set: {
//             status: "active",
//             emailVerified: true,
//             verifiedAt: new Date(),
//           },
//           $unset: {
//             pendingExpiresAt: "",
//           },
//         },
//         {
//           returnDocument: "after",
//         }
//       );

//       var user =
//         result && result.value !== undefined
//           ? result.value
//           : result;

//       if (!user) {
//         return res.status(404).json({
//           Message: "Account could not be verified",
//         });
//       }

//       var exhibitorPending = false;

//       if (
//         user.requestedRole === "Exhibitor" &&
//         user.companyName
//       ) {

//         var exists = await exhibitorReqs.findOne({
//           userId: user._id,
//           status: "pending",
//         });

//         if (!exists) {

//           await exhibitorReqs.insertOne({
//             userId: user._id,
//             companyName: user.companyName,
//             status: "pending",
//             createdAt: new Date(),
//           });
//         }

//         exhibitorPending = true;
//       }

//       return res.json({

//         Message: exhibitorPending
//           ? "Email verified. You can login now. Your exhibitor request is waiting for admin approval."
//           : "Email verified. You can login now.",

//         Status: "active",
//       });

//     } catch (error) {
//       return serverError(res, error);
//     }
//   }
// );

// /* ================= RESEND OTP ================= */

// router.post(
//   "/resend-otp",
//   otpSendLimiter,
//   validate(emailOnlySchema),
//   async function (req, res) {

//     try {

//       var user = await users.findOne({
//         email: req.body.email,
//       });

//       if (user && user.status === "pending") {
//         await sendOtp(user, "verify");
//       }

//       return res.json({
//         Message: "If that account needs verification, an OTP has been sent or can be requested later.",
//       });

//     } catch (error) {
//       return serverError(res, error);
//     }
//   }
// );

// /* ================= LOGIN ================= */

// router.post(
//   "/login",
//   loginLimiter,
//   validate(loginSchema),
//   async function (req, res) {

//     try {

//       var input = req.body;

//       var invalid = function () {
//         return res.status(401).json({
//           Message: "Wrong Credentials!",
//         });
//       };

//       var user = await users.findOne({
//         email: input.email,
//       });

//       if (!user) {
//         await bcrypt.compare(input.password, DUMMY_HASH);
//         return invalid();
//       }

//       if (
//         user.lockUntil &&
//         user.lockUntil > new Date()
//       ) {
//         return res.status(423).json({
//           Message: "Account temporarily locked. Try again later.",
//         });
//       }

//       var passmatched = await bcrypt.compare(
//         input.password,
//         user.password
//       );

//       if (!passmatched) {

//         var attempts = (user.failedAttempts || 0) + 1;

//         var set =
//           attempts >= MAX_ATTEMPTS
//             ? {
//                 failedAttempts: 0,
//                 lockUntil: new Date(
//                   Date.now() + LOCK_MINUTES * 60 * 1000
//                 ),
//               }
//             : {
//                 failedAttempts: attempts,
//               };

//         await users.updateOne(
//           { _id: user._id },
//           { $set: set }
//         );

//         return invalid();
//       }

//       if (user.status === "pending") {

//         var sent = await sendOtp(user, "verify");

//         return res.status(403).json({

//           Message: sent
//             ? "Email not verified. OTP sent to your email."
//             : "Email not verified. Please wait before requesting another OTP.",

//           Status: "pending",
//         });
//       }

//       if (user.status !== "active") {
//         return res.status(403).json({
//           Message: "Account not active",
//           Status: user.status,
//         });
//       }

//       await users.updateOne(
//         { _id: user._id },
//         {
//           $set: {
//             failedAttempts: 0,
//             lockUntil: null,
//             lastLoginAt: new Date(),
//           },
//         }
//       );

//       var token = await startSession(user, res);

//       await safeEmail(
//         user.email,
//         "Account Logged In",
//         "Dear User! Your account was logged in recently. If this was not you, reset your password."
//       );

//       return res.json({

//         Message:
//           user.role === "Admin"
//             ? "Login Successful Admin!"
//             : "Login Successful User!",

//         Role: user.role,
//         Status: user.status,
//         Token: token,
//       });

//     } catch (error) {
//       return serverError(res, error);
//     }
//   }
// );

// /* ================= REFRESH TOKEN ================= */

// router.post("/refresh", async function (req, res) {

//   try {

//     var raw =
//       req.cookies && req.cookies.refreshToken;

//     if (
//       typeof raw !== "string" ||
//       raw.length !== 96
//     ) {
//       return res.status(401).json({
//         Message: "Unauthorized",
//       });
//     }

//     var doc = await refreshTokens.findOne({
//       tokenHash: sha256(raw),
//     });

//     if (
//       !doc ||
//       doc.expiresAt < new Date()
//     ) {
//       return res.status(401).json({
//         Message: "Session expired",
//       });
//     }

//     var deleted = await refreshTokens.deleteOne({
//       _id: doc._id,
//     });

//     if (deleted.deletedCount !== 1) {
//       return res.status(401).json({
//         Message: "Session expired",
//       });
//     }

//     var user = await users.findOne({
//       _id: doc.userId,
//     });

//     if (!user || user.status !== "active") {
//       return res.status(401).json({
//         Message: "Unauthorized",
//       });
//     }

//     var token = await startSession(user, res);

//     return res.json({
//       Role: user.role,
//       Status: user.status,
//       Token: token,
//     });

//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= LOGOUT ================= */

// router.post("/logout", async function (req, res) {

//   try {

//     var raw =
//       req.cookies && req.cookies.refreshToken;

//     if (typeof raw === "string") {

//       await refreshTokens.deleteOne({
//         tokenHash: sha256(raw),
//       });
//     }

//     res.clearCookie("refreshToken", {
//       path: "/",
//       httpOnly: true,
//       secure: isProd,
//       sameSite: "strict",
//     });

//     return res.json({
//       Message: "Logged out",
//     });

//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= LOGOUT ALL ================= */


// router.post(
//   "/logout-all",
//   async function (req, res) {
//     try {
//       var refreshToken = req.cookies?.refreshToken;

//       if (!refreshToken) {
//         return res.status(401).json({
//           Message: "Please login first",
//         });
//       }

//       var tokenHash = sha256(refreshToken);

//       var session = await refreshTokens.findOne({
//         tokenHash: tokenHash,
//         expiresAt: { $gt: new Date() },
//       });

//       if (!session) {
//         return res.status(401).json({
//           Message: "Invalid or expired session",
//         });
//       }

//       await refreshTokens.deleteMany({
//         userId: session.userId,
//       });

//       res.clearCookie("refreshToken", {
//         path: "/",
//         httpOnly: true,
//         secure: isProd,
//         sameSite: "strict",
//       });

//       return res.json({
//         Message: "Successfully logged out from all devices",
//       });

//     } catch (error) {
//       return serverError(res, error);
//     }
//   }
// );

// // router.post(
// //   "/logout-all",
// //   auth(),
// //   async function (req, res) {

// //     try {

// //       await refreshTokens.deleteMany({
// //         userId: new ObjectId(req.user.id),
// //       });

// //       res.clearCookie("refreshToken", {
// //         path: "/",
// //         httpOnly: true,
// //         secure: isProd,
// //         sameSite: "strict",
// //       });

// //       return res.json({
// //         Message: "Logged out from all devices",
// //       });

// //     } catch (error) {
// //       return serverError(res, error);
// //     }
// //   }
// // );

// /* ================= FORGOT PASSWORD ================= */

// router.post(
//   "/forgot-password",
//   otpSendLimiter,
//   validate(emailOnlySchema),
//   async function (req, res) {
//     try {

//       var user = await users.findOne({
//         email: req.body.email,
//       });

//       // Check whether user exists
//       if (!user) {
//         return res.status(404).json({
//           Message: "This email is not registered",
//         });
//       }

//       // Send password reset OTP
//       var emailSent = await sendOtp(user, "reset");

//       if (!emailSent) {
//         return res.status(429).json({
//           Message: "OTP could not be sent. Please try again later.",
//         });
//       }

//       return res.status(200).json({
//         Message: "Password reset OTP sent successfully",
//       });

//     } catch (error) {
//       return serverError(res, error);
//     }
//   }
// );


// // router.post(
// //   "/forgot-password",
// //   otpSendLimiter,
// //   validate(emailOnlySchema),
// //   async function (req, res) {

// //     try {

// //       var user = await users.findOne({
// //         email: req.body.email,
// //       });

// //       if (user) {
// //         await sendOtp(user, "reset");
// //       }

// //       return res.json({
// //         Message: "If that email exists, an OTP has been sent",
// //       });

// //     } catch (error) {
// //       return serverError(res, error);
// //     }
// //   }
// // );

// /* ================= RESET PASSWORD ================= */

// router.post(
//   "/reset-password",
//   otpCheckLimiter,
//   validate(resetSchema),
//   async function (req, res) {

//     try {

//       var user = await users.findOne({
//         email: req.body.email,
//       });

//       if (!user) {
//         return res.status(400).json({
//           Message: "Invalid or expired OTP",
//         });
//       }

//       var ok = await checkOtp(
//         req.body.email,
//         "reset",
//         req.body.otp
//       );

//       if (!ok) {
//         return res.status(400).json({
//           Message: "Invalid or expired OTP",
//         });
//       }

//       var hashedpassword = await bcrypt.hash(
//         req.body.password,
//         BCRYPT_COST
//       );

//       await users.updateOne(
//         { _id: user._id },
//         {
//           $set: {
//             password: hashedpassword,
//             failedAttempts: 0,
//             lockUntil: null,
//             passwordChangedAt: new Date(),
//           },
//         }
//       );

//       await refreshTokens.deleteMany({
//         userId: user._id,
//       });

//       await safeEmail(
//         user.email,
//         "Password Changed",
//         "Your password was changed. If this was not you, contact support immediately."
//       );

//       return res.json({
//         Message: "Password updated",
//       });

//     } catch (error) {
//       return serverError(res, error);
//     }
//   }
// );

// /* ================= MY PROFILE ================= */

// router.get("/myprofile", auth(), async function (req, res) {

//   try {

//     var user = await users.findOne(
//       {
//         _id: new ObjectId(req.user.id),
//       },
//       {
//         projection: {
//           password: 0,
//           failedAttempts: 0,
//           lockUntil: 0,
//         },
//       }
//     );

//     if (!user) {
//       return res.status(404).json({
//         Message: "No User Found",
//       });
//     }

//     return res.json(user);

//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= UPDATE MY ACCOUNT ================= */


// router.put(
//   "/update-profile",
//   auth(),
//   async function (req, res) {
//     try {

//       var userId = new ObjectId(req.user.id);
//       var body = req.body || {};  

//       // Allowed fields
//       var allowedFields = ["name", "email", "password"];

//       var invalidFields = Object.keys(body).filter(
//         function (field) {
//           return !allowedFields.includes(field);
//         }
//       );

//       if (invalidFields.length > 0) {
//         return res.status(400).json({
//           Message: "Invalid fields provided",
//           Fields: invalidFields,
//         });
//       }

//       var user = await users.findOne({
//         _id: userId,
//       });

//       if (!user) {
//         return res.status(404).json({
//           Message: "No User Found",
//         });
//       }

//       var updateData = {};
//       var emailChanged = false;
//       var passwordChanged = false;
//       var newEmail = null;

//       // ================= NAME =================

//       if (body.name !== undefined) {

//         if (
//           typeof body.name !== "string" ||
//           body.name.trim().length < 2 ||
//           body.name.trim().length > 60 ||
//           !/^[\p{L}\p{N} .'-]+$/u.test(body.name.trim())
//         ) {
//           return res.status(400).json({
//             Message: "Name must be 2 to 60 characters",
//           });
//         }

//         if (body.name.trim() !== user.name) {
//           updateData.name = body.name.trim();
//         }
//       }

//       // ================= EMAIL =================

//       if (body.email !== undefined) {

//         var emailResult = emailField.safeParse(body.email);

//         if (!emailResult.success) {
//           return res.status(400).json({
//             Message: "Please enter a valid email address",
//           });
//         }

//         newEmail = emailResult.data;

//         if (newEmail !== user.email) {

//           var existingEmail = await users.findOne({
//             email: newEmail,
//             _id: { $ne: userId },
//           });

//           if (existingEmail) {
//             return res.status(409).json({
//               Message: "This email is already registered",
//             });
//           }

//           emailChanged = true;
//         }
//       }

//       // ================= PASSWORD =================

//       if (body.password !== undefined) {

//         var passwordResult = passwordField.safeParse(
//           body.password
//         );

//         if (!passwordResult.success) {
//           return res.status(400).json({
//             Message: "Password validation failed",
//             Errors: passwordResult.error.issues.map(
//               function (issue) {
//                 return issue.message;
//               }
//             ),
//           });
//         }

//         var hashedPassword = await bcrypt.hash(
//           passwordResult.data,
//           BCRYPT_COST
//         );

//         updateData.password = hashedPassword;
//         updateData.passwordChangedAt = new Date();
//         updateData.failedAttempts = 0;
//         updateData.lockUntil = null;

//         passwordChanged = true;
//       }

//       // ================= CHECK CHANGES =================

//       if (
//         Object.keys(updateData).length === 0 &&
//         !emailChanged
//       ) {
//         return res.status(400).json({
//           Message: "No changes provided",
//         });
//       }

//       // ================= SEND EMAIL OTP =================

//       if (emailChanged) {

//         var otpUser = {
//           ...user,
//           email: newEmail,
//         };

//         var emailSent = await sendOtp(
//           otpUser,
//           "change-email"
//         );

//         if (!emailSent) {
//           return res.status(429).json({
//             Message: "OTP could not be sent. Please try again later.",
//           });
//         }

//         // Store new email temporarily.
//         // Original email remains unchanged until OTP verification.
//         updateData.pendingEmail = newEmail;
//       }

//       updateData.updatedAt = new Date();

//       // ================= UPDATE DATABASE =================

//       await users.updateOne(
//         { _id: userId },
//         {
//           $set: updateData,
//         }
//       );

//       // ================= PASSWORD SECURITY =================

//       if (passwordChanged) {

//         await refreshTokens.deleteMany({
//           userId: userId,
//         });

//         res.clearCookie("refreshToken", {
//           path: "/",
//           httpOnly: true,
//           secure: isProd,
//           sameSite: "strict",
//         });
//       }

//       // ================= GET UPDATED PROFILE =================

//       var updatedUser = await users.findOne(
//         { _id: userId },
//         {
//           projection: {
//             password: 0,
//             failedAttempts: 0,
//             lockUntil: 0,
//           },
//         }
//       );

//       return res.status(200).json({

//         Message: emailChanged
//           ? "Profile updated. OTP sent to your new email. Verify it to complete the email change."
//           : "Profile updated successfully",

//         EmailVerificationRequired: emailChanged,
//         PasswordChanged: passwordChanged,

//         User: updatedUser,

//       });

//     } catch (error) {

//       if (error && error.code === 11000) {
//         return res.status(409).json({
//           Message: "This email is already registered",
//         });
//       }

//       return serverError(res, error);
//     }
//   }
// );


// /* ================= VERIFY EMAIL CHANGE ================= */

// router.post(
//   "/verify-email-change",
//   auth(),
//   otpCheckLimiter,
//   validate(verifyOtpSchema),
//   async function (req, res) {
//     try {
//       var userId = new ObjectId(req.user.id);
//       var newEmail = req.body.email;

//       // Find logged-in user with the requested pending email
//       var user = await users.findOne({
//         _id: userId,
//         pendingEmail: newEmail
//       });

//       if (!user) {
//         return res.status(404).json({
//           Message: "Email change request not found"
//         });
//       }

//       // Check whether another account already uses this email
//       var existingEmail = await users.findOne({
//         email: newEmail,
//         _id: { $ne: userId }
//       });

//       if (existingEmail) {
//         return res.status(409).json({
//           Message: "This email is already registered"
//         });
//       }

//       // Verify OTP generated for change-email purpose
//       var verified = await checkOtp(
//         newEmail,
//         "change-email",
//         req.body.otp
//       );

//       if (!verified) {
//         return res.status(400).json({
//           Message: "Invalid or expired OTP"
//         });
//       }

//       // Update original email after successful OTP verification
//       var result = await users.updateOne(
//         {
//           _id: userId,
//           pendingEmail: newEmail
//         },
//         {
//           $set: {
//             email: newEmail,
//             emailVerified: true,
//             verifiedAt: new Date(),
//             updatedAt: new Date()
//           },
//           $unset: {
//             pendingEmail: ""
//           }
//         }
//       );

//       if (result.modifiedCount !== 1) {
//         return res.status(400).json({
//           Message: "Email could not be updated"
//         });
//       }

//       return res.status(200).json({
//         Message: "Email updated and verified successfully",
//         Email: newEmail
//       });

//     } catch (error) {
//       if (error && error.code === 11000) {
//         return res.status(409).json({
//           Message: "This email is already registered"
//         });
//       }

//       return serverError(res, error);
//     }
//   }
// );

// /* ============ RESEND EMAIL CHANGE OTP ============ */

// router.post("/resend-email-change-otp", auth(), async function (req, res) {
//   try {
//     var newEmail = req.body.email;

//     if (!newEmail) {
//       return res.status(400).json({
//         Message: "Email is required"
//       });
//     }

//     var user = await users.findOne({
//       _id: new ObjectId(req.user.id),
//       pendingEmail: newEmail
//     });

//     if (!user) {
//       return res.status(404).json({
//         Message: "Pending email change request not found"
//       });
//     }

//     var sent = await sendOtp(
//       { ...user, email: newEmail },
//       "change-email"
//     );

//     if (!sent) {
//       return res.status(429).json({
//         Message: "Please wait before requesting another OTP"
//       });
//     }

//     return res.status(200).json({
//       Message: "New email verification OTP sent successfully"
//     });

//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= DELETE MY ACCOUNT ================= */

// router.delete(
//   "/delete-profile",
//   auth(),
//   deleteMeLimiter,
//   validate(deleteMeSchema),
//   async function (req, res) {

//     try {

//       var uid = new ObjectId(req.user.id);

//       var user = await users.findOne({
//         _id: uid,
//       });

//       if (!user) {
//         return res.status(404).json({
//           Message: "No User Found",
//         });
//       }

//       if (user.role === "Admin") {
//         return res.status(403).json({
//           Message: "Admin account cannot be self-deleted",
//         });
//       }

//       var ok = await bcrypt.compare(
//         req.body.password,
//         user.password
//       );

//       if (!ok) {
//         return res.status(401).json({
//           Message: "Wrong Credentials!",
//         });
//       }

//       await users.deleteOne({ _id: uid });

//       await refreshTokens.deleteMany({
//         userId: uid,
//       });

//       await otps.deleteMany({
//         email: user.email,
//       });

//       await exhibitorReqs.deleteMany({
//         userId: uid,
//       });

//       res.clearCookie("refreshToken", {
//         path: "/",
//         httpOnly: true,
//         secure: isProd,
//         sameSite: "strict",
//       });

//       await safeEmail(
//         user.email,
//         "Account Deleted",
//         "Your account has been deleted. If this was not you, contact support immediately."
//       );

//       return res.json({
//         Message: "Account deleted",
//       });

//     } catch (error) {
//       return serverError(res, error);
//     }
//   }
// );

// /* ================= EXHIBITOR FLOW ================= */

// // Apply to become an Exhibitor.

// router.post(
//   "/apply-exhibitor",
//   auth(),
//   validate(applySchema),
//   async function (req, res) {

//     try {

//       var uid = new ObjectId(req.user.id);

//       var user = await users.findOne({
//         _id: uid,
//       });

//       if (!user || user.status !== "active") {
//         return res.status(403).json({
//           Message: "Forbidden",
//         });
//       }

//       if (user.role === "Exhibitor") {
//         return res.status(400).json({
//           Message: "Already an Exhibitor",
//         });
//       }

//       var exists = await exhibitorReqs.findOne({
//         userId: uid,
//         status: "pending",
//       });

//       if (exists) {
//         return res.status(409).json({
//           Message: "Request already pending",
//         });
//       }

//       await exhibitorReqs.insertOne({
//         userId: uid,
//         companyName: req.body.companyName,
//         status: "pending",
//         createdAt: new Date(),
//       });

//       return res.status(201).json({
//         Message: "Request submitted",
//         Status: "pending",
//       });

//     } catch (error) {
//       return serverError(res, error);
//     }
//   }
// );

// // Check own Exhibitor request status.

// router.get(
//   "/exhibitor-status",
//   auth(),
//   async function (req, res) {

//     try {

//       var result = await exhibitorReqs.findOne(
//         {
//           userId: new ObjectId(req.user.id),
//         },
//         {
//           sort: { createdAt: -1 },
//         }
//       );

//       return res.json({
//         Status: result ? result.status : "none",
//       });

//     } catch (error) {
//       return serverError(res, error);
//     }
//   }
// );

// // Admin: list Exhibitor requests.

// router.get(
//   "/exhibitor-requests",
//   auth("Admin"),
//   async function (req, res) {

//     try {

//       var allowed = [
//         "pending",
//         "approved",
//         "rejected",
//       ];

//       var filter =
//         allowed.indexOf(req.query.status) !== -1
//           ? { status: req.query.status }
//           : {};

//       var list = await exhibitorReqs
//         .find(filter)
//         .sort({ createdAt: -1 })
//         .limit(100)
//         .toArray();

//       return res.json(list);

//     } catch (error) {
//       return serverError(res, error);
//     }
//   }
// );

// // Admin: approve or reject Exhibitor request.

// async function reviewRequest(req, res, newStatus) {

//   try {

//     if (!ObjectId.isValid(req.params.id)) {
//       return res.status(400).json({
//         Message: "Invalid id",
//       });
//     }

//     var result = await exhibitorReqs.findOneAndUpdate(
//       {
//         _id: new ObjectId(req.params.id),
//         status: "pending",
//       },
//       {
//         $set: {
//           status: newStatus,
//           reviewedBy: new ObjectId(req.user.id),
//           reviewedAt: new Date(),
//         },
//       },
//       {
//         returnDocument: "after",
//       }
//     );

//     var doc =
//       result && result.value !== undefined
//         ? result.value
//         : result;

//     if (!doc) {
//       return res.status(404).json({
//         Message: "Pending request not found",
//       });
//     }

//     if (newStatus === "approved") {

//       await users.updateOne(
//         { _id: doc.userId },
//         {
//           $set: {
//             role: "Exhibitor",
//           },
//         }
//       );
//     }

//     var user = await users.findOne({
//       _id: doc.userId,
//     });

//     if (user) {

//       await safeEmail(
//         user.email,
//         "Exhibitor Request " + newStatus,
//         "Your exhibitor request has been " + newStatus + "."
//       );
//     }

//     return res.json({
//       Message: "Request " + newStatus,
//     });

//   } catch (error) {
//     return serverError(res, error);
//   }
// }

// router.patch(
//   "/exhibitor-requests/:id/approve",
//   auth("Admin"),
//   function (req, res) {
//     return reviewRequest(req, res, "approved");
//   }
// );

// router.patch(
//   "/exhibitor-requests/:id/reject",
//   auth("Admin"),
//   function (req, res) {
//     return reviewRequest(req, res, "rejected");
//   }
// );

// /* ================= ADMIN ROUTES ================= */

// router.get(
//   "/dashboard",
//   auth("Admin"),
//   function (req, res) {
//     return res.json({
//       Message: "Admin Dashboard",
//     });
//   }
// );

// router.get(
//   "/admin",
//   auth("Admin"),
//   function (req, res) {
//     return res.json({
//       Message: "Admin",
//     });
//   }
// );

// // Block or unblock users.

// async function setBlocked(req, res, block) {

//   try {

//     if (!ObjectId.isValid(req.params.id)) {
//       return res.status(400).json({
//         Message: "Invalid id",
//       });
//     }

//     if (req.params.id === req.user.id) {
//       return res.status(400).json({
//         Message: "You cannot block yourself",
//       });
//     }

//     var from = block ? "active" : "blocked";
//     var to = block ? "blocked" : "active";

//     var filter = {
//       _id: new ObjectId(req.params.id),
//       status: from,
//     };

//     if (block) {
//       filter.role = { $ne: "Admin" };
//     }

//     var result = await users.findOneAndUpdate(
//       filter,
//       {
//         $set: {
//           status: to,
//           statusChangedAt: new Date(),
//         },
//       },
//       {
//         returnDocument: "after",
//         projection: { email: 1 },
//       }
//     );

//     var user =
//       result && result.value !== undefined
//         ? result.value
//         : result;

//     if (!user) {
//       return res.status(404).json({
//         Message: "User not found or status cannot be changed",
//       });
//     }

//     if (block) {

//       await refreshTokens.deleteMany({
//         userId: user._id,
//       });
//     }

//     return res.json({
//       Message: block ? "User blocked" : "User unblocked",
//       Status: to,
//     });

//   } catch (error) {
//     return serverError(res, error);
//   }
// }

// router.patch(
//   "/users/:id/block",
//   auth("Admin"),
//   function (req, res) {
//     return setBlocked(req, res, true);
//   }
// );

// router.patch(
//   "/users/:id/unblock",
//   auth("Admin"),
//   function (req, res) {
//     return setBlocked(req, res, false);
//   }
// );

// // Admin: delete user.

// router.delete(
//   "/delete/:id",
//   auth("Admin"),
//   async function (req, res) {

//     try {

//       if (!ObjectId.isValid(req.params.id)) {
//         return res.status(400).json({
//           Message: "Invalid id",
//         });
//       }

//       if (req.params.id === req.user.id) {
//         return res.status(400).json({
//           Message: "You cannot delete yourself",
//         });
//       }

//       var result = await users.findOneAndDelete(
//         {
//           _id: new ObjectId(req.params.id),
//         },
//         {
//           projection: {
//             email: 1,
//             role: 1,
//           },
//         }
//       );

//       var deleted =
//         result && result.value !== undefined
//           ? result.value
//           : result;

//       if (!deleted) {
//         return res.status(404).json({
//           Message: "No User Found",
//         });
//       }

//       await refreshTokens.deleteMany({
//         userId: deleted._id,
//       });

//       await otps.deleteMany({
//         email: deleted.email,
//       });

//       await exhibitorReqs.deleteMany({
//         userId: deleted._id,
//       });

//       return res.json({
//         Message: "Deleted",
//       });

//     } catch (error) {
//       return serverError(res, error);
//     }
//   }
// );

// /* ================= EXPORT ================= */

// module.exports = router;
