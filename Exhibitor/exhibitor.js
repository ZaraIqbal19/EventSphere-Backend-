// ============================================================
// Exhibitor.js  -  EXHIBITOR PANEL  (mounted at /exhibitor)
//
// Every route in this file requires a JWT whose role is "Exhibitor"
// (router.use(auth("Exhibitor"))). A user becomes an Exhibitor after
// an Organizer / Admin approves the Exhibitor request; the user must
// log in again (or call /auth/refresh) to get a token with that role.
//
// Sections: Company profile, Expo applications, Booths, Products,
// Booth staff, Messages, Neighbors.
// ============================================================
var express = require("express");
var rateLimit = require("express-rate-limit");
var multer = require("multer");
var fs = require("fs");
var path = require("path");
var crypto = require("crypto");
var { z } = require("zod");
var { MongoClient, ObjectId } = require("mongodb");
var { auth } = require("../Authentication & Authorization/auth");
require("dotenv").config();

var router = express.Router();

/* ================= CONFIG ================= */
var MAX_BOOTHS_PER_EXPO = 500;
var MAX_BOOTHS_PER_EXHIBITOR = 1;          // one exhibitor can hold this many booths in one expo
var MAX_PRODUCTS = 50;                     // products/services per exhibitor
var MAX_STAFF = 20;                        // staff members per exhibitor
var MAX_DOCS_PER_APPLICATION = 5;
var MAX_FILE_BYTES = 5 * 1024 * 1024;      // 5 MB
var OID_RE = /^[0-9a-fA-F]{24}$/;
var UPLOAD_DIR = path.join(__dirname, "..", "uploads", "exhibitor-docs");   // private folder, files are not served publicly
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

/* ================= DB ================= */
var mongoserver = new MongoClient(process.env.MONGO_URL, { maxPoolSize: 20 });
var db = mongoserver.db(process.env.DATABASE_NAME || "EventSphereManagement");
var users = db.collection("users");
var exhibitorReqs = db.collection("exhibitor_requests");

var expos = db.collection("expos");
var booths = db.collection("booths");
var expoApps = db.collection("expo_applications");
var profiles = db.collection("exhibitor_profiles");
var products = db.collection("exhibitor_products");
var staff = db.collection("booth_staff");
var messages = db.collection("messages");

var ready = (async function () {
  await mongoserver.connect();
  await expoApps.createIndex({ userId: 1, expoId: 1 }, { unique: true });   // one application per expo
  await expoApps.createIndex({ expoId: 1, status: 1, createdAt: -1 });
  await profiles.createIndex({ userId: 1 }, { unique: true });
  await products.createIndex({ userId: 1, createdAt: -1 });
  await staff.createIndex({ userId: 1, createdAt: -1 });
  await booths.createIndex({ exhibitorId: 1 });
  await messages.createIndex({ toUserId: 1, createdAt: -1 });
  await messages.createIndex({ fromUserId: 1, createdAt: -1 });
})();
ready.catch(function (e) {
  console.error("Exhibitor DB init failed:", e);
  process.exit(1);
});
router.use(async function (req, res, next) {
  try { await ready; next(); } catch (e) { res.status(503).json({ Message: "Service unavailable" }); }
});

/* ================= SECURITY FOR THE WHOLE ROUTER ================= */
var limiter = function (minutes, max) {
  return rateLimit({
    windowMs: minutes * 60 * 1000,
    max: max,
    standardHeaders: true,
    legacyHeaders: false,
    message: { Message: "Too many requests, please try again later" },
  });
};
router.use(limiter(15, 600));
router.use(auth("Exhibitor"));                  // every route below is Exhibitor only
var uploadLimiter = limiter(60, 20);            // document uploads
var messageLimiter = limiter(60, 30);           // sending messages

// Ids in the URL must look like a MongoDB ObjectId, otherwise 400
["expoId", "boothId", "applicationId", "productId", "staffId", "messageId"].forEach(function (name) {
  router.param(name, function (req, res, next, val) {
    if (!OID_RE.test(val)) return res.status(400).json({ Message: "Invalid id" });
    next();
  });
});

/* ================= HELPERS ================= */
var serverError = function (res, error) {
  console.error(error);
  return res.status(500).json({ Message: "Something went wrong" });
};
var unwrap = function (r) { return r && (r.value !== undefined ? r.value : r); };   // driver version safe
var me = function (req) { return new ObjectId(req.user.id); };



// copy of an object without undefined values (so a PUT never writes "undefined")
function defined(obj) {
  var out = {};
  Object.keys(obj).forEach(function (k) { if (obj[k] !== undefined) out[k] = obj[k]; });
  return out;
}

// company name: profile first, then the approved exhibitor request, then the name given at registration
async function companyNameOf(userId) {
  var p = await profiles.findOne({ userId: userId }, { projection: { companyName: 1 } });
  if (p && p.companyName) return p.companyName;
  var r = await exhibitorReqs.findOne(
    { userId: userId, status: "approved" },
    { sort: { createdAt: -1 }, projection: { companyName: 1 } }
  );
  if (r && r.companyName) return r.companyName;
  var u = await users.findOne({ _id: userId }, { projection: { companyName: 1 } });
  return (u && u.companyName) || null;
}

/* ================= VALIDATION ================= */
var validate = function (schema) {
  return function (req, res, next) {
    var r = schema.safeParse(req.body);
    if (!r.success) {
      return res.status(400).json({ Message: "Validation failed", Errors: r.error.issues.map(function (i) { return i.message; }) });
    }
    req.body = r.data;                                   // only cleaned data goes forward
    next();
  };
};
var nonEmpty = function (d) { return Object.keys(defined(d)).length > 0; };

// These texts are shown to attendees, so < and > are blocked (protection against stored script injection)
var noTags = function (v) { return !/[<>]/.test(v); };
var tagMsg = "Characters < and > are not allowed";
var shortText = function (min, max) { return z.string().trim().min(min).max(max).refine(noTags, tagMsg); };
var textBlock = function (max) { return z.string().trim().max(max).refine(noTags, tagMsg); };
var emailField = z.string().trim().toLowerCase().email().max(100);
var phoneField = z.string().trim().regex(/^[+0-9 ()-]{7,20}$/, "Invalid phone number");
var linkField = z.string().trim().max(300).refine(function (v) { return /^https?:\/\/[^\s<>"']+$/i.test(v); }, "Must be a valid http(s) link");
var logoField = z.string().trim().max(300).refine(function (v) {
  return /^https?:\/\/[^\s<>"']+$/i.test(v) || (/^\/uploads\/[A-Za-z0-9._\/-]+$/.test(v) && v.indexOf("..") === -1);
}, "Logo must be an http(s) link or an /uploads/ path");
var oidField = z.string().regex(OID_RE, "Invalid id");

var profileBase = z.object({
  companyName: shortText(2, 100),
  description: textBlock(2000),
  category: shortText(2, 60),
  website: linkField,
  logoUrl: logoField,
  contactEmail: emailField,
  contactPhone: phoneField,
  address: shortText(2, 200),
});
var updateProfileSchema = profileBase.partial().strict().refine(nonEmpty, { message: "Nothing to update" });

var applySchema = z.object({
  expoId: oidField,
  message: textBlock(1000).optional(),
}).strict();

var boothInfoSchema = z.object({
  title: shortText(2, 100),
  description: textBlock(1000),
  website: linkField,
  contactEmail: emailField,
}).partial().strict().refine(nonEmpty, { message: "Nothing to update" });

var productBase = z.object({
  name: shortText(2, 100),
  type: z.enum(["product", "service"]),
  description: textBlock(1000),
  category: shortText(2, 60),
  price: z.number().min(0).max(1000000000).nullable(),
});
var createProductSchema = productBase.partial({ description: true, category: true, price: true }).strict();
var updateProductSchema = productBase.partial().strict().refine(nonEmpty, { message: "Nothing to update" });

var staffBase = z.object({
  name: shortText(2, 100),
  position: shortText(2, 100),
  email: emailField,
  phone: phoneField,
  boothId: oidField.nullable(),
});
var createStaffSchema = staffBase.partial({ position: true, email: true, phone: true, boothId: true }).strict();
var updateStaffSchema = staffBase.partial().strict().refine(nonEmpty, { message: "Nothing to update" });

var messageSchema = z.object({
  toUserId: oidField.nullable().optional(),                        // empty = send to the organizers
  subject: shortText(2, 150),
  body: z.string().trim().min(1).max(5000).refine(noTags, tagMsg),
}).strict();

var pageFields = {
  page: z.coerce.number().int().min(1).max(100000).default(1),
  limit: z.coerce.number().int().min(1).max(50).default(20),
};
var applicationQuerySchema = z.object(Object.assign({}, pageFields, { status: z.enum(["pending", "approved", "rejected"]).optional() }));
var messageQuerySchema = z.object(Object.assign({}, pageFields, { box: z.enum(["inbox", "sent"]).default("inbox") }));
var neighborQuerySchema = z.object({ expoId: oidField.optional() });

// Validates req.query. On error it sends 400 and returns null.
function parseQuery(schema, req, res) {
  var q = schema.safeParse(req.query);
  if (!q.success) {
    res.status(400).json({ Message: "Invalid query", Errors: q.error.issues.map(function (i) { return i.message; }) });
    return null;
  }
  return q.data;
}

// ==========================================
// EXHIBITOR COMPANY PROFILE APIs
// ==========================================

/* ================= COMPANY PROFILE (tracker 46, 47) ================= */

// ---------- Get my company profile ----------
// GET /exhibitor/profile
// API Name : Get My Company Profile
// Purpose  : Returns the Exhibitor's company profile and basic account info (name, email).
// Role     : Exhibitor (Bearer token)
router.get("/profile", async function (req, res) {
  try {
    var uid = me(req);
    var r = await Promise.all([
      profiles.findOne({ userId: uid }),
      users.findOne({ _id: uid }, { projection: { name: 1, email: 1 } }),
    ]);
    if (!r[1]) return res.status(404).json({ Message: "No User Found" });
    var company = await companyNameOf(uid);
    var profile = Object.assign({ companyName: company }, r[0] || {});
    return res.json({ Profile: profile, Account: { name: r[1].name, email: r[1].email } });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Update my company profile (send only the fields that change) ----------
// PUT /exhibitor/profile
// API Name : Update My Company Profile
// Purpose  : Creates or updates the company profile; send only the fields that change. A new company name is copied to the Exhibitor's booths.
// Role     : Exhibitor (Bearer token)
router.put("/profile", validate(updateProfileSchema), async function (req, res) {
  try {
    var uid = me(req);
    var d = defined(req.body);
    var now = new Date();
    var doc = unwrap(await profiles.findOneAndUpdate(
      { userId: uid },
      { $set: Object.assign({}, d, { updatedAt: now }), $setOnInsert: { createdAt: now } },
      { upsert: true, returnDocument: "after" }
    ));
    // booths already reserved show the new company name
    if (d.companyName) await booths.updateMany({ exhibitorId: uid }, { $set: { companyName: d.companyName } });
   
    return res.json({ Message: "Profile updated", Profile: doc });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// EXPO APPLICATION APIs
// ==========================================

/* ================= EXPO APPLICATIONS (tracker 48, 49, 50, 51) ================= */

// what the exhibitor is allowed to see about a document (the stored file name stays private)
var docView = function (d) {
  return { id: d._id, originalName: d.originalName, mime: d.mime, size: d.size, uploadedAt: d.uploadedAt };
};

// ---------- Apply for an expo ----------
// POST /exhibitor/applications
// API Name : Apply For An Expo
// Purpose  : Submits an application to exhibit at a published expo (one application per expo).
// Role     : Exhibitor (Bearer token)
router.post("/applications", validate(applySchema), async function (req, res) {
  try {
    var uid = me(req);
    var expo = await expos.findOne({ _id: new ObjectId(req.body.expoId) });
    if (!expo || expo.status !== "published") return res.status(404).json({ Message: "Expo not found or not open for applications" });
    if (expo.endDate <= new Date()) return res.status(400).json({ Message: "This expo has already ended" });

    var company = await companyNameOf(uid);
    if (!company) return res.status(400).json({ Message: "Add your company name in your profile first" });

    var now = new Date();
    var doc = {
      userId: uid,
      expoId: expo._id,
      companyName: company,
      message: req.body.message || "",
      status: "pending",
      documents: [],
      createdAt: now,
      updatedAt: now,
    };
    var r = await expoApps.insertOne(doc);
    doc._id = r.insertedId;
    
    return res.status(201).json({ Message: "Application submitted", Status: "pending", ApplicationId: doc._id });
  } catch (error) {
    if (error && error.code === 11000) return res.status(409).json({ Message: "You already applied for this expo" });
    return serverError(res, error);
  }
});

// ---------- My applications (?status=pending&page=1&limit=20) ----------
// GET /exhibitor/applications
// API Name : List My Expo Applications
// Purpose  : Lists the Exhibitor's own expo applications (?status=&page=&limit=).
// Role     : Exhibitor (Bearer token)
router.get("/applications", async function (req, res) {
  try {
    var q = parseQuery(applicationQuerySchema, req, res);
    if (!q) return;
    var match = { userId: me(req) };
    if (q.status) match.status = q.status;
    var r = await Promise.all([
      expoApps.countDocuments(match),
      expoApps.aggregate([
        { $match: match },
        { $sort: { createdAt: -1 } },
        { $skip: (q.page - 1) * q.limit },
        { $limit: q.limit },
        { $lookup: { from: "expos", localField: "expoId", foreignField: "_id", as: "expo" } },
        { $unwind: { path: "$expo", preserveNullAndEmptyArrays: true } },
        {
          $project: {
            expoId: 1, companyName: 1, status: 1, createdAt: 1, reviewedAt: 1,
            expoTitle: "$expo.title",
            documents: { $size: { $ifNull: ["$documents", []] } },
          },
        },
      ]).toArray(),
    ]);
    return res.json({ Page: q.page, Limit: q.limit, Total: r[0], Applications: r[1] });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- One application (details, status and documents) ----------
// GET /exhibitor/applications/:applicationId
// API Name : Get One Expo Application
// Purpose  : Returns one of the Exhibitor's applications with its status and documents.
// Role     : Exhibitor (Bearer token)
router.get("/applications/:applicationId", async function (req, res) {
  try {
    var app = await expoApps.findOne({ _id: new ObjectId(req.params.applicationId), userId: me(req) });
    if (!app) return res.status(404).json({ Message: "Application not found" });
    var expo = await expos.findOne({ _id: app.expoId }, { projection: { title: 1, startDate: 1, endDate: 1, location: 1 } });
    return res.json({
      Application: {
        id: app._id,
        expoId: app.expoId,
        companyName: app.companyName,
        message: app.message,
        status: app.status,
        createdAt: app.createdAt,
        reviewedAt: app.reviewedAt || null,
        documents: (app.documents || []).map(docView),
      },
      Expo: expo,
    });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Upload a document for an application (pdf, png or jpg, max 5 MB) ----------
var upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: MAX_FILE_BYTES, files: 1 } });

// real file type from the first bytes (the browser's file type can be faked)
function detectType(buf) {
  if (buf.length >= 4 && buf.slice(0, 4).toString("latin1") === "%PDF") return { ext: "pdf", mime: "application/pdf" };
  if (buf.length >= 8 && buf.slice(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return { ext: "png", mime: "image/png" };
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return { ext: "jpg", mime: "image/jpeg" };
  return null;
}

// POST /exhibitor/applications/:applicationId/documents
// API Name : Upload Application Document
// Purpose  : Uploads a PDF / PNG / JPG (max 5 MB, field name 'file') to a pending application. Max 5 documents.
// Role     : Exhibitor (Bearer token)
router.post("/applications/:applicationId/documents", uploadLimiter, function (req, res, next) {
  upload.single("file")(req, res, function (err) {
    if (!err) return next();
    if (err.code === "LIMIT_FILE_SIZE") return res.status(413).json({ Message: "File is too large (max 5 MB)" });
    return res.status(400).json({ Message: "Upload failed. Send one file in the field named \"file\"." });
  });
}, async function (req, res) {
  var savedPath = null;
  try {
    if (!req.file) return res.status(400).json({ Message: "Send one file in the field named \"file\"" });
    var type = detectType(req.file.buffer);
    if (!type) return res.status(400).json({ Message: "Only PDF, PNG and JPG files are allowed" });

    var uid = me(req);
    var appId = new ObjectId(req.params.applicationId);
    var app = await expoApps.findOne({ _id: appId, userId: uid }, { projection: { status: 1 } });
    if (!app) return res.status(404).json({ Message: "Application not found" });
    if (app.status !== "pending") return res.status(409).json({ Message: "Documents can only be added while the application is pending" });

    var storedName = crypto.randomBytes(16).toString("hex") + "." + type.ext;      // random name, user input is never used in the path
    savedPath = path.join(UPLOAD_DIR, storedName);
    await fs.promises.writeFile(savedPath, req.file.buffer);

    var record = {
      _id: new ObjectId(),
      originalName: String(req.file.originalname || "file").replace(/[<>\x00-\x1f]/g, "").slice(0, 100),
      storedName: storedName,
      mime: type.mime,
      size: req.file.size,
      uploadedAt: new Date(),
    };
    var filter = { _id: appId, userId: uid, status: "pending" };
    filter["documents." + (MAX_DOCS_PER_APPLICATION - 1)] = { $exists: false };     // fewer than the limit
    var r = await expoApps.updateOne(filter, { $push: { documents: record }, $set: { updatedAt: new Date() } });
    if (r.matchedCount !== 1) {
      await fs.promises.unlink(savedPath).catch(function () { });
      return res.status(409).json({ Message: "Document limit reached (" + MAX_DOCS_PER_APPLICATION + ") or the application is no longer pending" });
    }
   
    return res.status(201).json({ Message: "Document uploaded", Document: docView(record) });
  } catch (error) {
    if (savedPath) await fs.promises.unlink(savedPath).catch(function () { });
    return serverError(res, error);
  }
});

// ==========================================
// EXHIBITOR BOOTH APIs
// ==========================================

/* ================= BOOTHS (tracker 52, 53, 54, 55) ================= */

// ---------- Free booths of a published expo (the floor plan) ----------
// GET /exhibitor/expos/:expoId/booths/available
// API Name : List Available Booths
// Purpose  : Free booths and the floor plan of a published expo.
// Role     : Exhibitor (Bearer token)
router.get("/expos/:expoId/booths/available", async function (req, res) {
  try {
    var expo = await expos.findOne({ _id: new ObjectId(req.params.expoId), status: "published" });
    if (!expo) return res.status(404).json({ Message: "Expo not found" });
    var list = await booths.find({ expoId: expo._id, exhibitorId: null })
      .project({ boothNumber: 1, size: 1, price: 1, notes: 1, x: 1, y: 1, width: 1, height: 1 })
      .sort({ boothNumber: 1 })
      .limit(MAX_BOOTHS_PER_EXPO)
      .toArray();
    return res.json({
      Expo: { id: expo._id, title: expo.title, startDate: expo.startDate, endDate: expo.endDate },
      FloorPlan: expo.floorPlan,
      Booths: list,
    });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- My booths (in all expos) ----------
// GET /exhibitor/booths/mine
// API Name : List My Booths
// Purpose  : Booths held by this Exhibitor in all expos.
// Role     : Exhibitor (Bearer token)
router.get("/booths/mine", async function (req, res) {
  try {
    var list = await booths.aggregate([
      { $match: { exhibitorId: me(req) } },
      { $sort: { assignedAt: -1 } },
      { $limit: 100 },
      { $lookup: { from: "expos", localField: "expoId", foreignField: "_id", as: "expo" } },
      { $unwind: { path: "$expo", preserveNullAndEmptyArrays: true } },
      {
        $project: {
          boothNumber: 1, size: 1, price: 1, notes: 1, x: 1, y: 1, width: 1, height: 1,
          display: 1, assignedAt: 1, expoId: 1, expoTitle: "$expo.title",
        },
      },
    ]).toArray();
    return res.json({ Booths: list });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Select (reserve) a free booth ----------
// POST /exhibitor/booths/:boothId/select
// API Name : Select (Reserve) A Booth
// Purpose  : Reserves a free booth. Needs an approved expo application; booth limit per expo applies.
// Role     : Exhibitor (Bearer token)
router.post("/booths/:boothId/select", async function (req, res) {
  try {
    var uid = me(req);
    var boothId = new ObjectId(req.params.boothId);
    var booth = await booths.findOne({ _id: boothId });
    if (!booth) return res.status(404).json({ Message: "Booth not found" });

    var expo = await expos.findOne({ _id: booth.expoId, status: "published" });
    if (!expo || expo.endDate <= new Date()) return res.status(409).json({ Message: "This expo is not open for booth selection" });

    var application = await expoApps.findOne({ userId: uid, expoId: booth.expoId, status: "approved" }, { projection: { _id: 1 } });
    if (!application) return res.status(403).json({ Message: "You need an approved application for this expo first" });

    var held = await booths.countDocuments({ expoId: booth.expoId, exhibitorId: uid });
    if (held >= MAX_BOOTHS_PER_EXHIBITOR) return res.status(409).json({ Message: "You already hold " + held + " booth(s) in this expo (limit " + MAX_BOOTHS_PER_EXHIBITOR + ")" });

    var company = await companyNameOf(uid);
    var now = new Date();
    // only succeeds if the booth is still free (safe even if two exhibitors click at the same time)
    var b = unwrap(await booths.findOneAndUpdate(
      { _id: boothId, exhibitorId: null },
      { $set: { exhibitorId: uid, companyName: company, assignedAt: now, updatedAt: now } },
      { returnDocument: "after" }
    ));
    if (!b) return res.status(409).json({ Message: "This booth was just taken. Please choose another one." });

    // if two requests of the same exhibitor ran together, give the extra booth back
    var after = await booths.countDocuments({ expoId: booth.expoId, exhibitorId: uid });
    if (after > MAX_BOOTHS_PER_EXHIBITOR) {
      await booths.updateOne(
        { _id: boothId, exhibitorId: uid },
        { $set: { exhibitorId: null, companyName: null, updatedAt: new Date() }, $unset: { assignedAt: "" } }
      );
      return res.status(409).json({ Message: "Booth limit reached for this expo" });
    }
   
    return res.json({ Message: "Booth reserved", Booth: b });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Update the display details of my booth (number, size, price and assignment stay with the organizer) ----------
// PUT /exhibitor/booths/:boothId
// API Name : Update My Booth Display Details
// Purpose  : Updates the display info (title, description, website, contact email) of the Exhibitor's own booth.
// Role     : Exhibitor (Bearer token)
router.put("/booths/:boothId", validate(boothInfoSchema), async function (req, res) {
  try {
    var d = defined(req.body);
    var set = { updatedAt: new Date() };
    Object.keys(d).forEach(function (k) { set["display." + k] = d[k]; });
    var boothId = new ObjectId(req.params.boothId);
    var b = unwrap(await booths.findOneAndUpdate(
      { _id: boothId, exhibitorId: me(req) },
      { $set: set },
      { returnDocument: "after" }
    ));
    if (!b) return res.status(404).json({ Message: "Booth not found or it is not yours" });
   
    return res.json({ Message: "Booth information updated", Booth: b });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// PRODUCT & SERVICE APIs
// ==========================================

/* ================= PRODUCTS AND SERVICES (tracker 56, 57, 58, 59) ================= */

// POST /exhibitor/products
// API Name : Add Product / Service
// Purpose  : Adds a product or service to the Exhibitor's catalogue (max 50).
// Role     : Exhibitor (Bearer token)
router.post("/products", validate(createProductSchema), async function (req, res) {
  try {
    var uid = me(req);
    var count = await products.countDocuments({ userId: uid });
    if (count >= MAX_PRODUCTS) return res.status(409).json({ Message: "Limit reached (" + MAX_PRODUCTS + " products/services)" });
    var input = req.body;
    var now = new Date();
    var doc = {
      userId: uid,
      name: input.name,
      type: input.type,
      description: input.description || "",
      category: input.category || "",
      price: input.price === undefined ? null : input.price,
      createdAt: now,
      updatedAt: now,
    };
    var r = await products.insertOne(doc);
    doc._id = r.insertedId;
    return res.status(201).json({ Message: "Added", Product: doc });
  } catch (error) {
    return serverError(res, error);
  }
});

// GET /exhibitor/products
// API Name : List My Products / Services
// Purpose  : Lists the Exhibitor's products and services.
// Role     : Exhibitor (Bearer token)
router.get("/products", async function (req, res) {
  try {
    var list = await products.find({ userId: me(req) }).sort({ createdAt: -1 }).limit(MAX_PRODUCTS).toArray();
    return res.json({ Products: list });
  } catch (error) {
    return serverError(res, error);
  }
});

// PUT /exhibitor/products/:productId
// API Name : Update Product / Service
// Purpose  : Updates one of the Exhibitor's products or services.
// Role     : Exhibitor (Bearer token)
router.put("/products/:productId", validate(updateProductSchema), async function (req, res) {
  try {
    var set = Object.assign({}, defined(req.body), { updatedAt: new Date() });
    var doc = unwrap(await products.findOneAndUpdate(
      { _id: new ObjectId(req.params.productId), userId: me(req) },
      { $set: set },
      { returnDocument: "after" }
    ));
    if (!doc) return res.status(404).json({ Message: "Not found" });
    return res.json({ Message: "Updated", Product: doc });
  } catch (error) {
    return serverError(res, error);
  }
});

// DELETE /exhibitor/products/:productId
// API Name : Delete Product / Service
// Purpose  : Deletes one of the Exhibitor's products or services.
// Role     : Exhibitor (Bearer token)
router.delete("/products/:productId", async function (req, res) {
  try {
    var del = await products.deleteOne({ _id: new ObjectId(req.params.productId), userId: me(req) });
    if (del.deletedCount !== 1) return res.status(404).json({ Message: "Not found" });
    return res.json({ Message: "Deleted" });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// BOOTH STAFF APIs
// ==========================================

/* ================= BOOTH STAFF (tracker 60, 61, 62, 63) ================= */

// boothId (optional) must be one of my own booths
async function isMyBooth(uid, boothId) {
  var b = await booths.findOne({ _id: new ObjectId(boothId), exhibitorId: uid }, { projection: { _id: 1 } });
  return !!b;
}

// POST /exhibitor/staff
// API Name : Add Booth Staff Member
// Purpose  : Adds a staff member (max 20); boothId, if given, must be one of the Exhibitor's booths.
// Role     : Exhibitor (Bearer token)
router.post("/staff", validate(createStaffSchema), async function (req, res) {
  try {
    var uid = me(req);
    var input = req.body;
    var count = await staff.countDocuments({ userId: uid });
    if (count >= MAX_STAFF) return res.status(409).json({ Message: "Limit reached (" + MAX_STAFF + " staff members)" });
    if (input.boothId && !(await isMyBooth(uid, input.boothId))) return res.status(400).json({ Message: "boothId must be one of your booths" });

    var now = new Date();
    var doc = {
      userId: uid,
      name: input.name,
      position: input.position || "",
      email: input.email || null,
      phone: input.phone || null,
      boothId: input.boothId ? new ObjectId(input.boothId) : null,
      createdAt: now,
      updatedAt: now,
    };
    var r = await staff.insertOne(doc);
    doc._id = r.insertedId;
    return res.status(201).json({ Message: "Staff member added", Staff: doc });
  } catch (error) {
    return serverError(res, error);
  }
});

// GET /exhibitor/staff
// API Name : List Booth Staff
// Purpose  : Lists the Exhibitor's staff members.
// Role     : Exhibitor (Bearer token)
router.get("/staff", async function (req, res) {
  try {
    var list = await staff.find({ userId: me(req) }).sort({ createdAt: -1 }).limit(MAX_STAFF).toArray();
    return res.json({ Staff: list });
  } catch (error) {
    return serverError(res, error);
  }
});

// PUT /exhibitor/staff/:staffId
// API Name : Update Booth Staff Member
// Purpose  : Updates a staff member.
// Role     : Exhibitor (Bearer token)
router.put("/staff/:staffId", validate(updateStaffSchema), async function (req, res) {
  try {
    var uid = me(req);
    var d = defined(req.body);
    if (d.boothId && !(await isMyBooth(uid, d.boothId))) return res.status(400).json({ Message: "boothId must be one of your booths" });
    if (d.boothId) d.boothId = new ObjectId(d.boothId);          // null stays null (removes the booth link)
    var doc = unwrap(await staff.findOneAndUpdate(
      { _id: new ObjectId(req.params.staffId), userId: uid },
      { $set: Object.assign({}, d, { updatedAt: new Date() }) },
      { returnDocument: "after" }
    ));
    if (!doc) return res.status(404).json({ Message: "Staff member not found" });
    return res.json({ Message: "Updated", Staff: doc });
  } catch (error) {
    return serverError(res, error);
  }
});

// DELETE /exhibitor/staff/:staffId
// API Name : Remove Booth Staff Member
// Purpose  : Removes a staff member.
// Role     : Exhibitor (Bearer token)
router.delete("/staff/:staffId", async function (req, res) {
  try {
    var del = await staff.deleteOne({ _id: new ObjectId(req.params.staffId), userId: me(req) });
    if (del.deletedCount !== 1) return res.status(404).json({ Message: "Staff member not found" });
    return res.json({ Message: "Removed" });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// MESSAGE & NEIGHBOR APIs
// ==========================================

/* ================= COMMUNICATION (tracker 64, 65 + neighbors) ================= */

// ---------- My messages (?box=inbox or sent, page, limit) ----------
// GET /exhibitor/messages
// API Name : List My Messages
// Purpose  : Inbox or sent messages (?box=inbox|sent&page=&limit=) with the unread count.
// Role     : Exhibitor (Bearer token)
router.get("/messages", async function (req, res) {
  try {
    var q = parseQuery(messageQuerySchema, req, res);
    if (!q) return;
    var uid = me(req);
    var sent = q.box === "sent";
    var filter = sent ? { fromUserId: uid } : { toUserId: uid };
    var otherField = sent ? "toUserId" : "fromUserId";
    var r = await Promise.all([
      messages.countDocuments(filter),
      messages.countDocuments({ toUserId: uid, readAt: null }),
      messages.aggregate([
        { $match: filter },
        { $sort: { createdAt: -1 } },
        { $skip: (q.page - 1) * q.limit },
        { $limit: q.limit },
        { $lookup: { from: "users", localField: otherField, foreignField: "_id", as: "other" } },
        { $unwind: { path: "$other", preserveNullAndEmptyArrays: true } },
        {
          $project: {                                            // only the name and role of the other person
            subject: 1, body: 1, createdAt: 1, readAt: 1, fromUserId: 1, toUserId: 1,
            otherName: { $ifNull: ["$other.name", "Organizer"] },
            otherRole: "$other.role",
          },
        },
      ]).toArray(),
    ]);
    return res.json({ Page: q.page, Limit: q.limit, Box: q.box, Total: r[0], Unread: r[1], Messages: r[2] });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Mark one received message as read ----------
// PATCH /exhibitor/messages/:messageId/read
// API Name : Mark Message As Read
// Purpose  : Marks one received message as read.
// Role     : Exhibitor (Bearer token)
router.patch("/messages/:messageId/read", async function (req, res) {
  try {
    var m = await messages.findOne({ _id: new ObjectId(req.params.messageId), toUserId: me(req) }, { projection: { readAt: 1 } });
    if (!m) return res.status(404).json({ Message: "Message not found" });
    if (!m.readAt) await messages.updateOne({ _id: m._id, readAt: null }, { $set: { readAt: new Date() } });
    return res.json({ Message: "Marked as read" });
  } catch (error) {
    return serverError(res, error);
  }
});

// Who can I message? An active admin, or an active exhibitor who has a booth in one of my expos.
async function canMessage(uid, toId) {
  var target = await users.findOne({ _id: toId, status: "active" }, { projection: { role: 1 } });
  if (!target) return false;
  if (target.role === "Admin") return true;
  if (target.role !== "Exhibitor") return false;
  var myExpos = await booths.distinct("expoId", { exhibitorId: uid });
  if (!myExpos.length) return false;
  var shared = await booths.findOne({ exhibitorId: toId, expoId: { $in: myExpos } }, { projection: { _id: 1 } });
  return !!shared;
}

// ---------- Send a message (no toUserId = to the organizers) ----------
// POST /exhibitor/messages
// API Name : Send Message
// Purpose  : Sends a message to the organizers (no toUserId) or to an Exhibitor who shares an expo.
// Role     : Exhibitor (Bearer token)
router.post("/messages", messageLimiter, validate(messageSchema), async function (req, res) {
  try {
    var uid = me(req);
    var to = req.body.toUserId ? new ObjectId(req.body.toUserId) : null;
    if (to && to.equals(uid)) return res.status(400).json({ Message: "You cannot message yourself" });
    if (to && !(await canMessage(uid, to))) {
      return res.status(403).json({ Message: "You can only message organizers or exhibitors who share an expo with you" });
    }
    var doc = {
      fromUserId: uid,
      fromRole: "Exhibitor",
      toUserId: to,
      subject: req.body.subject,
      body: req.body.body,
      createdAt: new Date(),
      readAt: null,
    };
    var r = await messages.insertOne(doc);
    return res.status(201).json({ Message: "Message sent", MessageId: r.insertedId });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Neighboring exhibitors (same expo) with their public contact details (?expoId=...) ----------
// GET /exhibitor/neighbors
// API Name : List Neighboring Exhibitors
// Purpose  : Exhibitors in the same expo(s) with their public contact details (?expoId=).
// Role     : Exhibitor (Bearer token)
router.get("/neighbors", async function (req, res) {
  try {
    var q = parseQuery(neighborQuerySchema, req, res);
    if (!q) return;
    var uid = me(req);
    var mine = await booths.distinct("expoId", { exhibitorId: uid });
    if (q.expoId) mine = mine.filter(function (id) { return String(id) === q.expoId; });
    if (mine.length === 0) return res.json({ Neighbors: [] });

    var list = await booths.aggregate([
      { $match: { expoId: { $in: mine }, exhibitorId: { $nin: [null, uid] } } },
      { $limit: 200 },
      { $lookup: { from: "exhibitor_profiles", localField: "exhibitorId", foreignField: "userId", as: "profile" } },
      { $unwind: { path: "$profile", preserveNullAndEmptyArrays: true } },
      {
        $project: {                                                // only what the exhibitor put in the public profile
          expoId: 1, boothNumber: 1, exhibitorId: 1, companyName: 1,
          category: "$profile.category", website: "$profile.website",
          contactEmail: "$profile.contactEmail", contactPhone: "$profile.contactPhone",
        },
      },
    ]).toArray();
    return res.json({ Neighbors: list });
  } catch (error) {
    return serverError(res, error);
  }
});

module.exports = router;

//exihibitor ki apis hai purani

// var express = require("express");
// var rateLimit = require("express-rate-limit");
// var multer = require("multer");
// var fs = require("fs");
// var path = require("path");
// var crypto = require("crypto");
// var { z } = require("zod");
// var { MongoClient, ObjectId } = require("mongodb");
// var { auth } = require("../Authentication & Authorization/auth");
// require("dotenv").config();

// var router = express.Router();

// /* ================= CONFIG ================= */
// var MAX_BOOTHS_PER_EXPO = 500;
// var MAX_BOOTHS_PER_EXHIBITOR = 1;          // one exhibitor can hold this many booths in one expo
// var MAX_PRODUCTS = 50;                     // products/services per exhibitor
// var MAX_STAFF = 20;                        // staff members per exhibitor
// var MAX_DOCS_PER_APPLICATION = 5;
// var MAX_FILE_BYTES = 5 * 1024 * 1024;      // 5 MB
// var OID_RE = /^[0-9a-fA-F]{24}$/;
// var UPLOAD_DIR = path.join(__dirname, "..", "uploads", "exhibitor-docs");   // private folder, files are not served publicly
// fs.mkdirSync(UPLOAD_DIR, { recursive: true });

// /* ================= DB ================= */
// var mongoserver = new MongoClient(process.env.MONGO_URL, { maxPoolSize: 20 });
// var db = mongoserver.db(process.env.DATABASE_NAME || "EventSphereManagement");
// var users = db.collection("users");
// var exhibitorReqs = db.collection("exhibitor_requests");

// var expos = db.collection("expos");
// var booths = db.collection("booths");
// var expoApps = db.collection("expo_applications");
// var profiles = db.collection("exhibitor_profiles");
// var products = db.collection("exhibitor_products");
// var staff = db.collection("booth_staff");
// var messages = db.collection("messages");

// var ready = (async function () {
//   await mongoserver.connect();
//   await expoApps.createIndex({ userId: 1, expoId: 1 }, { unique: true });   // one application per expo
//   await expoApps.createIndex({ expoId: 1, status: 1, createdAt: -1 });
//   await profiles.createIndex({ userId: 1 }, { unique: true });
//   await products.createIndex({ userId: 1, createdAt: -1 });
//   await staff.createIndex({ userId: 1, createdAt: -1 });
//   await booths.createIndex({ exhibitorId: 1 });
//   await messages.createIndex({ toUserId: 1, createdAt: -1 });
//   await messages.createIndex({ fromUserId: 1, createdAt: -1 });
// })();
// ready.catch(function (e) {
//   console.error("Exhibitor DB init failed:", e);
//   process.exit(1);
// });
// router.use(async function (req, res, next) {
//   try { await ready; next(); } catch (e) { res.status(503).json({ Message: "Service unavailable" }); }
// });

// /* ================= SECURITY FOR THE WHOLE ROUTER ================= */
// var limiter = function (minutes, max) {
//   return rateLimit({
//     windowMs: minutes * 60 * 1000,
//     max: max,
//     standardHeaders: true,
//     legacyHeaders: false,
//     message: { Message: "Too many requests, please try again later" },
//   });
// };
// router.use(limiter(15, 600));
// router.use(auth("Exhibitor"));                  // every route below is Exhibitor only
// var uploadLimiter = limiter(60, 20);            // document uploads
// var messageLimiter = limiter(60, 30);           // sending messages

// // Ids in the URL must look like a MongoDB ObjectId, otherwise 400
// ["expoId", "boothId", "applicationId", "productId", "staffId", "messageId"].forEach(function (name) {
//   router.param(name, function (req, res, next, val) {
//     if (!OID_RE.test(val)) return res.status(400).json({ Message: "Invalid id" });
//     next();
//   });
// });

// /* ================= HELPERS ================= */
// var serverError = function (res, error) {
//   console.error(error);
//   return res.status(500).json({ Message: "Something went wrong" });
// };
// var unwrap = function (r) { return r && (r.value !== undefined ? r.value : r); };   // driver version safe
// var me = function (req) { return new ObjectId(req.user.id); };



// // copy of an object without undefined values (so a PUT never writes "undefined")
// function defined(obj) {
//   var out = {};
//   Object.keys(obj).forEach(function (k) { if (obj[k] !== undefined) out[k] = obj[k]; });
//   return out;
// }

// // company name: profile first, then the approved exhibitor request, then the name given at registration
// async function companyNameOf(userId) {
//   var p = await profiles.findOne({ userId: userId }, { projection: { companyName: 1 } });
//   if (p && p.companyName) return p.companyName;
//   var r = await exhibitorReqs.findOne(
//     { userId: userId, status: "approved" },
//     { sort: { createdAt: -1 }, projection: { companyName: 1 } }
//   );
//   if (r && r.companyName) return r.companyName;
//   var u = await users.findOne({ _id: userId }, { projection: { companyName: 1 } });
//   return (u && u.companyName) || null;
// }

// /* ================= VALIDATION ================= */
// var validate = function (schema) {
//   return function (req, res, next) {
//     var r = schema.safeParse(req.body);
//     if (!r.success) {
//       return res.status(400).json({ Message: "Validation failed", Errors: r.error.issues.map(function (i) { return i.message; }) });
//     }
//     req.body = r.data;                                   // only cleaned data goes forward
//     next();
//   };
// };
// var nonEmpty = function (d) { return Object.keys(defined(d)).length > 0; };

// // These texts are shown to attendees, so < and > are blocked (protection against stored script injection)
// var noTags = function (v) { return !/[<>]/.test(v); };
// var tagMsg = "Characters < and > are not allowed";
// var shortText = function (min, max) { return z.string().trim().min(min).max(max).refine(noTags, tagMsg); };
// var textBlock = function (max) { return z.string().trim().max(max).refine(noTags, tagMsg); };
// var emailField = z.string().trim().toLowerCase().email().max(100);
// var phoneField = z.string().trim().regex(/^[+0-9 ()-]{7,20}$/, "Invalid phone number");
// var linkField = z.string().trim().max(300).refine(function (v) { return /^https?:\/\/[^\s<>"']+$/i.test(v); }, "Must be a valid http(s) link");
// var logoField = z.string().trim().max(300).refine(function (v) {
//   return /^https?:\/\/[^\s<>"']+$/i.test(v) || (/^\/uploads\/[A-Za-z0-9._\/-]+$/.test(v) && v.indexOf("..") === -1);
// }, "Logo must be an http(s) link or an /uploads/ path");
// var oidField = z.string().regex(OID_RE, "Invalid id");

// var profileBase = z.object({
//   companyName: shortText(2, 100),
//   description: textBlock(2000),
//   category: shortText(2, 60),
//   website: linkField,
//   logoUrl: logoField,
//   contactEmail: emailField,
//   contactPhone: phoneField,
//   address: shortText(2, 200),
// });
// var updateProfileSchema = profileBase.partial().strict().refine(nonEmpty, { message: "Nothing to update" });

// var applySchema = z.object({
//   expoId: oidField,
//   message: textBlock(1000).optional(),
// }).strict();

// var boothInfoSchema = z.object({
//   title: shortText(2, 100),
//   description: textBlock(1000),
//   website: linkField,
//   contactEmail: emailField,
// }).partial().strict().refine(nonEmpty, { message: "Nothing to update" });

// var productBase = z.object({
//   name: shortText(2, 100),
//   type: z.enum(["product", "service"]),
//   description: textBlock(1000),
//   category: shortText(2, 60),
//   price: z.number().min(0).max(1000000000).nullable(),
// });
// var createProductSchema = productBase.partial({ description: true, category: true, price: true }).strict();
// var updateProductSchema = productBase.partial().strict().refine(nonEmpty, { message: "Nothing to update" });

// var staffBase = z.object({
//   name: shortText(2, 100),
//   position: shortText(2, 100),
//   email: emailField,
//   phone: phoneField,
//   boothId: oidField.nullable(),
// });
// var createStaffSchema = staffBase.partial({ position: true, email: true, phone: true, boothId: true }).strict();
// var updateStaffSchema = staffBase.partial().strict().refine(nonEmpty, { message: "Nothing to update" });

// var messageSchema = z.object({
//   toUserId: oidField.nullable().optional(),                        // empty = send to the organizers
//   subject: shortText(2, 150),
//   body: z.string().trim().min(1).max(5000).refine(noTags, tagMsg),
// }).strict();

// var pageFields = {
//   page: z.coerce.number().int().min(1).max(100000).default(1),
//   limit: z.coerce.number().int().min(1).max(50).default(20),
// };
// var applicationQuerySchema = z.object(Object.assign({}, pageFields, { status: z.enum(["pending", "approved", "rejected"]).optional() }));
// var messageQuerySchema = z.object(Object.assign({}, pageFields, { box: z.enum(["inbox", "sent"]).default("inbox") }));
// var neighborQuerySchema = z.object({ expoId: oidField.optional() });

// // Validates req.query. On error it sends 400 and returns null.
// function parseQuery(schema, req, res) {
//   var q = schema.safeParse(req.query);
//   if (!q.success) {
//     res.status(400).json({ Message: "Invalid query", Errors: q.error.issues.map(function (i) { return i.message; }) });
//     return null;
//   }
//   return q.data;
// }

// /* ================= COMPANY PROFILE (tracker 46, 47) ================= */

// // ---------- Get my company profile ----------
// router.get("/profile", async function (req, res) {
//   try {
//     var uid = me(req);
//     var r = await Promise.all([
//       profiles.findOne({ userId: uid }),
//       users.findOne({ _id: uid }, { projection: { name: 1, email: 1 } }),
//     ]);
//     if (!r[1]) return res.status(404).json({ Message: "No User Found" });
//     var company = await companyNameOf(uid);
//     var profile = Object.assign({ companyName: company }, r[0] || {});
//     return res.json({ Profile: profile, Account: { name: r[1].name, email: r[1].email } });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Update my company profile (send only the fields that change) ----------
// router.put("/profile", validate(updateProfileSchema), async function (req, res) {
//   try {
//     var uid = me(req);
//     var d = defined(req.body);
//     var now = new Date();
//     var doc = unwrap(await profiles.findOneAndUpdate(
//       { userId: uid },
//       { $set: Object.assign({}, d, { updatedAt: now }), $setOnInsert: { createdAt: now } },
//       { upsert: true, returnDocument: "after" }
//     ));
//     // booths already reserved show the new company name
//     if (d.companyName) await booths.updateMany({ exhibitorId: uid }, { $set: { companyName: d.companyName } });
   
//     return res.json({ Message: "Profile updated", Profile: doc });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= EXPO APPLICATIONS (tracker 48, 49, 50, 51) ================= */

// // what the exhibitor is allowed to see about a document (the stored file name stays private)
// var docView = function (d) {
//   return { id: d._id, originalName: d.originalName, mime: d.mime, size: d.size, uploadedAt: d.uploadedAt };
// };

// // ---------- Apply for an expo ----------
// router.post("/applications", validate(applySchema), async function (req, res) {
//   try {
//     var uid = me(req);
//     var expo = await expos.findOne({ _id: new ObjectId(req.body.expoId) });
//     if (!expo || expo.status !== "published") return res.status(404).json({ Message: "Expo not found or not open for applications" });
//     if (expo.endDate <= new Date()) return res.status(400).json({ Message: "This expo has already ended" });

//     var company = await companyNameOf(uid);
//     if (!company) return res.status(400).json({ Message: "Add your company name in your profile first" });

//     var now = new Date();
//     var doc = {
//       userId: uid,
//       expoId: expo._id,
//       companyName: company,
//       message: req.body.message || "",
//       status: "pending",
//       documents: [],
//       createdAt: now,
//       updatedAt: now,
//     };
//     var r = await expoApps.insertOne(doc);
//     doc._id = r.insertedId;
    
//     return res.status(201).json({ Message: "Application submitted", Status: "pending", ApplicationId: doc._id });
//   } catch (error) {
//     if (error && error.code === 11000) return res.status(409).json({ Message: "You already applied for this expo" });
//     return serverError(res, error);
//   }
// });

// // ---------- My applications (?status=pending&page=1&limit=20) ----------
// router.get("/applications", async function (req, res) {
//   try {
//     var q = parseQuery(applicationQuerySchema, req, res);
//     if (!q) return;
//     var match = { userId: me(req) };
//     if (q.status) match.status = q.status;
//     var r = await Promise.all([
//       expoApps.countDocuments(match),
//       expoApps.aggregate([
//         { $match: match },
//         { $sort: { createdAt: -1 } },
//         { $skip: (q.page - 1) * q.limit },
//         { $limit: q.limit },
//         { $lookup: { from: "expos", localField: "expoId", foreignField: "_id", as: "expo" } },
//         { $unwind: { path: "$expo", preserveNullAndEmptyArrays: true } },
//         {
//           $project: {
//             expoId: 1, companyName: 1, status: 1, createdAt: 1, reviewedAt: 1,
//             expoTitle: "$expo.title",
//             documents: { $size: { $ifNull: ["$documents", []] } },
//           },
//         },
//       ]).toArray(),
//     ]);
//     return res.json({ Page: q.page, Limit: q.limit, Total: r[0], Applications: r[1] });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- One application (details, status and documents) ----------
// router.get("/applications/:applicationId", async function (req, res) {
//   try {
//     var app = await expoApps.findOne({ _id: new ObjectId(req.params.applicationId), userId: me(req) });
//     if (!app) return res.status(404).json({ Message: "Application not found" });
//     var expo = await expos.findOne({ _id: app.expoId }, { projection: { title: 1, startDate: 1, endDate: 1, location: 1 } });
//     return res.json({
//       Application: {
//         id: app._id,
//         expoId: app.expoId,
//         companyName: app.companyName,
//         message: app.message,
//         status: app.status,
//         createdAt: app.createdAt,
//         reviewedAt: app.reviewedAt || null,
//         documents: (app.documents || []).map(docView),
//       },
//       Expo: expo,
//     });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Upload a document for an application (pdf, png or jpg, max 5 MB) ----------
// var upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: MAX_FILE_BYTES, files: 1 } });

// // real file type from the first bytes (the browser's file type can be faked)
// function detectType(buf) {
//   if (buf.length >= 4 && buf.slice(0, 4).toString("latin1") === "%PDF") return { ext: "pdf", mime: "application/pdf" };
//   if (buf.length >= 8 && buf.slice(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return { ext: "png", mime: "image/png" };
//   if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return { ext: "jpg", mime: "image/jpeg" };
//   return null;
// }

// router.post("/applications/:applicationId/documents", uploadLimiter, function (req, res, next) {
//   upload.single("file")(req, res, function (err) {
//     if (!err) return next();
//     if (err.code === "LIMIT_FILE_SIZE") return res.status(413).json({ Message: "File is too large (max 5 MB)" });
//     return res.status(400).json({ Message: "Upload failed. Send one file in the field named \"file\"." });
//   });
// }, async function (req, res) {
//   var savedPath = null;
//   try {
//     if (!req.file) return res.status(400).json({ Message: "Send one file in the field named \"file\"" });
//     var type = detectType(req.file.buffer);
//     if (!type) return res.status(400).json({ Message: "Only PDF, PNG and JPG files are allowed" });

//     var uid = me(req);
//     var appId = new ObjectId(req.params.applicationId);
//     var app = await expoApps.findOne({ _id: appId, userId: uid }, { projection: { status: 1 } });
//     if (!app) return res.status(404).json({ Message: "Application not found" });
//     if (app.status !== "pending") return res.status(409).json({ Message: "Documents can only be added while the application is pending" });

//     var storedName = crypto.randomBytes(16).toString("hex") + "." + type.ext;      // random name, user input is never used in the path
//     savedPath = path.join(UPLOAD_DIR, storedName);
//     await fs.promises.writeFile(savedPath, req.file.buffer);

//     var record = {
//       _id: new ObjectId(),
//       originalName: String(req.file.originalname || "file").replace(/[<>\x00-\x1f]/g, "").slice(0, 100),
//       storedName: storedName,
//       mime: type.mime,
//       size: req.file.size,
//       uploadedAt: new Date(),
//     };
//     var filter = { _id: appId, userId: uid, status: "pending" };
//     filter["documents." + (MAX_DOCS_PER_APPLICATION - 1)] = { $exists: false };     // fewer than the limit
//     var r = await expoApps.updateOne(filter, { $push: { documents: record }, $set: { updatedAt: new Date() } });
//     if (r.matchedCount !== 1) {
//       await fs.promises.unlink(savedPath).catch(function () { });
//       return res.status(409).json({ Message: "Document limit reached (" + MAX_DOCS_PER_APPLICATION + ") or the application is no longer pending" });
//     }
   
//     return res.status(201).json({ Message: "Document uploaded", Document: docView(record) });
//   } catch (error) {
//     if (savedPath) await fs.promises.unlink(savedPath).catch(function () { });
//     return serverError(res, error);
//   }
// });

// /* ================= BOOTHS (tracker 52, 53, 54, 55) ================= */

// // ---------- Free booths of a published expo (the floor plan) ----------
// router.get("/expos/:expoId/booths/available", async function (req, res) {
//   try {
//     var expo = await expos.findOne({ _id: new ObjectId(req.params.expoId), status: "published" });
//     if (!expo) return res.status(404).json({ Message: "Expo not found" });
//     var list = await booths.find({ expoId: expo._id, exhibitorId: null })
//       .project({ boothNumber: 1, size: 1, price: 1, notes: 1, x: 1, y: 1, width: 1, height: 1 })
//       .sort({ boothNumber: 1 })
//       .limit(MAX_BOOTHS_PER_EXPO)
//       .toArray();
//     return res.json({
//       Expo: { id: expo._id, title: expo.title, startDate: expo.startDate, endDate: expo.endDate },
//       FloorPlan: expo.floorPlan,
//       Booths: list,
//     });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- My booths (in all expos) ----------
// router.get("/booths/mine", async function (req, res) {
//   try {
//     var list = await booths.aggregate([
//       { $match: { exhibitorId: me(req) } },
//       { $sort: { assignedAt: -1 } },
//       { $limit: 100 },
//       { $lookup: { from: "expos", localField: "expoId", foreignField: "_id", as: "expo" } },
//       { $unwind: { path: "$expo", preserveNullAndEmptyArrays: true } },
//       {
//         $project: {
//           boothNumber: 1, size: 1, price: 1, notes: 1, x: 1, y: 1, width: 1, height: 1,
//           display: 1, assignedAt: 1, expoId: 1, expoTitle: "$expo.title",
//         },
//       },
//     ]).toArray();
//     return res.json({ Booths: list });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Select (reserve) a free booth ----------
// router.post("/booths/:boothId/select", async function (req, res) {
//   try {
//     var uid = me(req);
//     var boothId = new ObjectId(req.params.boothId);
//     var booth = await booths.findOne({ _id: boothId });
//     if (!booth) return res.status(404).json({ Message: "Booth not found" });

//     var expo = await expos.findOne({ _id: booth.expoId, status: "published" });
//     if (!expo || expo.endDate <= new Date()) return res.status(409).json({ Message: "This expo is not open for booth selection" });

//     var application = await expoApps.findOne({ userId: uid, expoId: booth.expoId, status: "approved" }, { projection: { _id: 1 } });
//     if (!application) return res.status(403).json({ Message: "You need an approved application for this expo first" });

//     var held = await booths.countDocuments({ expoId: booth.expoId, exhibitorId: uid });
//     if (held >= MAX_BOOTHS_PER_EXHIBITOR) return res.status(409).json({ Message: "You already hold " + held + " booth(s) in this expo (limit " + MAX_BOOTHS_PER_EXHIBITOR + ")" });

//     var company = await companyNameOf(uid);
//     var now = new Date();
//     // only succeeds if the booth is still free (safe even if two exhibitors click at the same time)
//     var b = unwrap(await booths.findOneAndUpdate(
//       { _id: boothId, exhibitorId: null },
//       { $set: { exhibitorId: uid, companyName: company, assignedAt: now, updatedAt: now } },
//       { returnDocument: "after" }
//     ));
//     if (!b) return res.status(409).json({ Message: "This booth was just taken. Please choose another one." });

//     // if two requests of the same exhibitor ran together, give the extra booth back
//     var after = await booths.countDocuments({ expoId: booth.expoId, exhibitorId: uid });
//     if (after > MAX_BOOTHS_PER_EXHIBITOR) {
//       await booths.updateOne(
//         { _id: boothId, exhibitorId: uid },
//         { $set: { exhibitorId: null, companyName: null, updatedAt: new Date() }, $unset: { assignedAt: "" } }
//       );
//       return res.status(409).json({ Message: "Booth limit reached for this expo" });
//     }
   
//     return res.json({ Message: "Booth reserved", Booth: b });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Update the display details of my booth (number, size, price and assignment stay with the organizer) ----------
// router.put("/booths/:boothId", validate(boothInfoSchema), async function (req, res) {
//   try {
//     var d = defined(req.body);
//     var set = { updatedAt: new Date() };
//     Object.keys(d).forEach(function (k) { set["display." + k] = d[k]; });
//     var boothId = new ObjectId(req.params.boothId);
//     var b = unwrap(await booths.findOneAndUpdate(
//       { _id: boothId, exhibitorId: me(req) },
//       { $set: set },
//       { returnDocument: "after" }
//     ));
//     if (!b) return res.status(404).json({ Message: "Booth not found or it is not yours" });
   
//     return res.json({ Message: "Booth information updated", Booth: b });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= PRODUCTS AND SERVICES (tracker 56, 57, 58, 59) ================= */

// router.post("/products", validate(createProductSchema), async function (req, res) {
//   try {
//     var uid = me(req);
//     var count = await products.countDocuments({ userId: uid });
//     if (count >= MAX_PRODUCTS) return res.status(409).json({ Message: "Limit reached (" + MAX_PRODUCTS + " products/services)" });
//     var input = req.body;
//     var now = new Date();
//     var doc = {
//       userId: uid,
//       name: input.name,
//       type: input.type,
//       description: input.description || "",
//       category: input.category || "",
//       price: input.price === undefined ? null : input.price,
//       createdAt: now,
//       updatedAt: now,
//     };
//     var r = await products.insertOne(doc);
//     doc._id = r.insertedId;
//     return res.status(201).json({ Message: "Added", Product: doc });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// router.get("/products", async function (req, res) {
//   try {
//     var list = await products.find({ userId: me(req) }).sort({ createdAt: -1 }).limit(MAX_PRODUCTS).toArray();
//     return res.json({ Products: list });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// router.put("/products/:productId", validate(updateProductSchema), async function (req, res) {
//   try {
//     var set = Object.assign({}, defined(req.body), { updatedAt: new Date() });
//     var doc = unwrap(await products.findOneAndUpdate(
//       { _id: new ObjectId(req.params.productId), userId: me(req) },
//       { $set: set },
//       { returnDocument: "after" }
//     ));
//     if (!doc) return res.status(404).json({ Message: "Not found" });
//     return res.json({ Message: "Updated", Product: doc });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// router.delete("/products/:productId", async function (req, res) {
//   try {
//     var del = await products.deleteOne({ _id: new ObjectId(req.params.productId), userId: me(req) });
//     if (del.deletedCount !== 1) return res.status(404).json({ Message: "Not found" });
//     return res.json({ Message: "Deleted" });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= BOOTH STAFF (tracker 60, 61, 62, 63) ================= */

// // boothId (optional) must be one of my own booths
// async function isMyBooth(uid, boothId) {
//   var b = await booths.findOne({ _id: new ObjectId(boothId), exhibitorId: uid }, { projection: { _id: 1 } });
//   return !!b;
// }

// router.post("/staff", validate(createStaffSchema), async function (req, res) {
//   try {
//     var uid = me(req);
//     var input = req.body;
//     var count = await staff.countDocuments({ userId: uid });
//     if (count >= MAX_STAFF) return res.status(409).json({ Message: "Limit reached (" + MAX_STAFF + " staff members)" });
//     if (input.boothId && !(await isMyBooth(uid, input.boothId))) return res.status(400).json({ Message: "boothId must be one of your booths" });

//     var now = new Date();
//     var doc = {
//       userId: uid,
//       name: input.name,
//       position: input.position || "",
//       email: input.email || null,
//       phone: input.phone || null,
//       boothId: input.boothId ? new ObjectId(input.boothId) : null,
//       createdAt: now,
//       updatedAt: now,
//     };
//     var r = await staff.insertOne(doc);
//     doc._id = r.insertedId;
//     return res.status(201).json({ Message: "Staff member added", Staff: doc });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// router.get("/staff", async function (req, res) {
//   try {
//     var list = await staff.find({ userId: me(req) }).sort({ createdAt: -1 }).limit(MAX_STAFF).toArray();
//     return res.json({ Staff: list });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// router.put("/staff/:staffId", validate(updateStaffSchema), async function (req, res) {
//   try {
//     var uid = me(req);
//     var d = defined(req.body);
//     if (d.boothId && !(await isMyBooth(uid, d.boothId))) return res.status(400).json({ Message: "boothId must be one of your booths" });
//     if (d.boothId) d.boothId = new ObjectId(d.boothId);          // null stays null (removes the booth link)
//     var doc = unwrap(await staff.findOneAndUpdate(
//       { _id: new ObjectId(req.params.staffId), userId: uid },
//       { $set: Object.assign({}, d, { updatedAt: new Date() }) },
//       { returnDocument: "after" }
//     ));
//     if (!doc) return res.status(404).json({ Message: "Staff member not found" });
//     return res.json({ Message: "Updated", Staff: doc });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// router.delete("/staff/:staffId", async function (req, res) {
//   try {
//     var del = await staff.deleteOne({ _id: new ObjectId(req.params.staffId), userId: me(req) });
//     if (del.deletedCount !== 1) return res.status(404).json({ Message: "Staff member not found" });
//     return res.json({ Message: "Removed" });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= COMMUNICATION (tracker 64, 65 + neighbors) ================= */

// // ---------- My messages (?box=inbox or sent, page, limit) ----------
// router.get("/messages", async function (req, res) {
//   try {
//     var q = parseQuery(messageQuerySchema, req, res);
//     if (!q) return;
//     var uid = me(req);
//     var sent = q.box === "sent";
//     var filter = sent ? { fromUserId: uid } : { toUserId: uid };
//     var otherField = sent ? "toUserId" : "fromUserId";
//     var r = await Promise.all([
//       messages.countDocuments(filter),
//       messages.countDocuments({ toUserId: uid, readAt: null }),
//       messages.aggregate([
//         { $match: filter },
//         { $sort: { createdAt: -1 } },
//         { $skip: (q.page - 1) * q.limit },
//         { $limit: q.limit },
//         { $lookup: { from: "users", localField: otherField, foreignField: "_id", as: "other" } },
//         { $unwind: { path: "$other", preserveNullAndEmptyArrays: true } },
//         {
//           $project: {                                            // only the name and role of the other person
//             subject: 1, body: 1, createdAt: 1, readAt: 1, fromUserId: 1, toUserId: 1,
//             otherName: { $ifNull: ["$other.name", "Organizer"] },
//             otherRole: "$other.role",
//           },
//         },
//       ]).toArray(),
//     ]);
//     return res.json({ Page: q.page, Limit: q.limit, Box: q.box, Total: r[0], Unread: r[1], Messages: r[2] });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Mark one received message as read ----------
// router.patch("/messages/:messageId/read", async function (req, res) {
//   try {
//     var m = await messages.findOne({ _id: new ObjectId(req.params.messageId), toUserId: me(req) }, { projection: { readAt: 1 } });
//     if (!m) return res.status(404).json({ Message: "Message not found" });
//     if (!m.readAt) await messages.updateOne({ _id: m._id, readAt: null }, { $set: { readAt: new Date() } });
//     return res.json({ Message: "Marked as read" });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // Who can I message? An active admin, or an active exhibitor who has a booth in one of my expos.
// async function canMessage(uid, toId) {
//   var target = await users.findOne({ _id: toId, status: "active" }, { projection: { role: 1 } });
//   if (!target) return false;
//   if (target.role === "Admin") return true;
//   if (target.role !== "Exhibitor") return false;
//   var myExpos = await booths.distinct("expoId", { exhibitorId: uid });
//   if (!myExpos.length) return false;
//   var shared = await booths.findOne({ exhibitorId: toId, expoId: { $in: myExpos } }, { projection: { _id: 1 } });
//   return !!shared;
// }

// // ---------- Send a message (no toUserId = to the organizers) ----------
// router.post("/messages", messageLimiter, validate(messageSchema), async function (req, res) {
//   try {
//     var uid = me(req);
//     var to = req.body.toUserId ? new ObjectId(req.body.toUserId) : null;
//     if (to && to.equals(uid)) return res.status(400).json({ Message: "You cannot message yourself" });
//     if (to && !(await canMessage(uid, to))) {
//       return res.status(403).json({ Message: "You can only message organizers or exhibitors who share an expo with you" });
//     }
//     var doc = {
//       fromUserId: uid,
//       fromRole: "Exhibitor",
//       toUserId: to,
//       subject: req.body.subject,
//       body: req.body.body,
//       createdAt: new Date(),
//       readAt: null,
//     };
//     var r = await messages.insertOne(doc);
//     return res.status(201).json({ Message: "Message sent", MessageId: r.insertedId });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Neighboring exhibitors (same expo) with their public contact details (?expoId=...) ----------
// router.get("/neighbors", async function (req, res) {
//   try {
//     var q = parseQuery(neighborQuerySchema, req, res);
//     if (!q) return;
//     var uid = me(req);
//     var mine = await booths.distinct("expoId", { exhibitorId: uid });
//     if (q.expoId) mine = mine.filter(function (id) { return String(id) === q.expoId; });
//     if (mine.length === 0) return res.json({ Neighbors: [] });

//     var list = await booths.aggregate([
//       { $match: { expoId: { $in: mine }, exhibitorId: { $nin: [null, uid] } } },
//       { $limit: 200 },
//       { $lookup: { from: "exhibitor_profiles", localField: "exhibitorId", foreignField: "userId", as: "profile" } },
//       { $unwind: { path: "$profile", preserveNullAndEmptyArrays: true } },
//       {
//         $project: {                                                // only what the exhibitor put in the public profile
//           expoId: 1, boothNumber: 1, exhibitorId: 1, companyName: 1,
//           category: "$profile.category", website: "$profile.website",
//           contactEmail: "$profile.contactEmail", contactPhone: "$profile.contactPhone",
//         },
//       },
//     ]).toArray();
//     return res.json({ Neighbors: list });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// module.exports = router;