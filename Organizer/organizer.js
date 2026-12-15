// ============================================================
// Organizer.js  -  ADMIN / ORGANIZER PANEL  (mounted at /organizer)
//
// Every route in this file requires a JWT whose role is
// "Organizer" or "Admin" (router.use(auth("Organizer", "Admin"))).
//
// Sections: Dashboard, Expos, Booths, Exhibitor allocation, Sessions,
// Analytics, Exhibitor approval, Expo applications, Reports, Inbox,
// Feedback, Support requests, and the user / exhibitor-role routes
// that were moved here from auth.js.
// ============================================================
var express = require("express");
var rateLimit = require("express-rate-limit");
var { z } = require("zod");
var { MongoClient, ObjectId } = require("mongodb");
var { auth } = require("../Authentication & Authorization/auth");
var path = require("path");
var sendemail = require("../Services/emailservice");
require("dotenv").config();

var router = express.Router();

/* ================= CONFIG ================= */
var EXPO_STATUSES = ["draft", "published", "completed", "cancelled"];
var BOOTH_SIZES = ["small", "medium", "large"];
var MAX_BOOTHS_PER_EXPO = 500;
var DEFAULT_FLOOR_PLAN = { width: 100, height: 100 };   // grid units (not pixels)
var OID_RE = /^[0-9a-fA-F]{24}$/;
var ISO_DT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/;

/* ================= DB ================= */
var mongoserver = new MongoClient(process.env.MONGO_URL, { maxPoolSize: 20 });
var db = mongoserver.db(process.env.DATABASE_NAME || "EventSphereManagement");
var users = db.collection("users");
var exhibitorReqs = db.collection("exhibitor_requests");
var expos = db.collection("expos");
var booths = db.collection("booths");
var sessions = db.collection("expo_sessions");
var registrations = db.collection("registrations");
var bookmarks = db.collection("bookmarks");
var boothVisits = db.collection("booth_visits");
var messages = db.collection("messages");
var feedback = db.collection("feedback");
var supportRequests = db.collection("support_requests");
var expoApps = db.collection("expo_applications");
var refreshTokens = db.collection("refresh_tokens");   // used by block / delete user (moved from auth.js)
var otps = db.collection("otps");                       // used by delete user (moved from auth.js)

var ready = (async function () {
  await mongoserver.connect();
  await expos.createIndex({ status: 1, startDate: -1 });
  await booths.createIndex({ expoId: 1, boothNumber: 1 }, { unique: true });   // no duplicate booth number in one expo
  await booths.createIndex({ exhibitorId: 1 });
  await sessions.createIndex({ expoId: 1, startTime: 1 });
  await sessions.createIndex({ expoId: 1, locationKey: 1, startTime: 1 });
  await exhibitorReqs.createIndex({ status: 1, createdAt: -1 });
  await messages.createIndex({ toUserId: 1, createdAt: -1 });
  await feedback.createIndex({ createdAt: -1 });
  await supportRequests.createIndex({ status: 1, createdAt: -1 });
  await expoApps.createIndex({ expoId: 1, status: 1, createdAt: -1 });
})();
ready.catch(function (e) {
  console.error("Organizer DB init failed:", e);
  process.exit(1);
});
router.use(async function (req, res, next) {
  try { await ready; next(); } catch (e) { res.status(503).json({ Message: "Service unavailable" }); }
});

/* ================= SECURITY FOR THE WHOLE ROUTER ================= */
router.use(rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 600,
  standardHeaders: true,
  legacyHeaders: false,
  message: { Message: "Too many requests, please try again later" },
}));
router.use(auth("Organizer", "Admin"));         // every route below is Organizer / Admin only

// Ids in the URL must look like a MongoDB ObjectId, otherwise 400 (stops bad input early)
["id", "boothId", "sessionId", "exhibitorId", "requestId", "messageId", "supportId", "applicationId", "docId"].forEach(function (name) {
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


// copy of an object without undefined values (so a PATCH never writes "undefined")
function defined(obj) {
  var out = {};
  Object.keys(obj).forEach(function (k) { if (obj[k] !== undefined) out[k] = obj[k]; });
  return out;
}

function rectsOverlap(a, b) {
  return a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y;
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

// short text: no < or > characters (extra protection against stored script injection)
var shortText = function (min, max) {
  return z.string().trim().min(min).max(max).refine(function (v) { return !/[<>]/.test(v); }, "Characters < and > are not allowed");
};
var longText = function (max) { return z.string().trim().max(max); };

// date-time must include a timezone, e.g. 2027-03-15T09:00:00Z
var isoDateTime = z.string()
  .regex(ISO_DT_RE, "Use ISO date-time with timezone, e.g. 2027-03-15T09:00:00Z")
  .refine(function (v) { return !isNaN(Date.parse(v)); }, "Invalid date")
  .transform(function (v) { return new Date(v); });

var floorPlanSchema = z.object({
  width: z.number().int().min(10).max(1000),
  height: z.number().int().min(10).max(1000),
}).strict();

var expoBase = z.object({
  title: shortText(3, 120),
  description: longText(2000),
  theme: shortText(2, 100),
  location: shortText(2, 200),
  startDate: isoDateTime,
  endDate: isoDateTime,
  floorPlan: floorPlanSchema,
});
var datesOk = function (d) { return !d.startDate || !d.endDate || d.endDate > d.startDate; };
var datesMsg = { message: "endDate must be after startDate", path: ["endDate"] };

var createExpoSchema = expoBase
  .partial({ description: true, theme: true, floorPlan: true })      // everything else is required
  .strict()
  .refine(datesOk, datesMsg);

var updateExpoSchema = expoBase
  .extend({ status: z.enum(EXPO_STATUSES) })
  .partial()
  .strict()
  .refine(nonEmpty, { message: "Nothing to update" })
  .refine(datesOk, datesMsg);

var boothBase = z.object({
  boothNumber: z.string().trim().min(1).max(20).regex(/^[A-Za-z0-9-]+$/, "Booth number: letters, numbers and - only"),
  size: z.enum(BOOTH_SIZES),
  price: z.number().min(0).max(10000000),
  notes: longText(500),
  x: z.number().int().min(0).max(1000),
  y: z.number().int().min(0).max(1000),
  width: z.number().int().min(1).max(1000),
  height: z.number().int().min(1).max(1000),
});
var createBoothSchema = boothBase
  .partial({ price: true, notes: true })                              // everything else is required
  .strict();
var updateBoothSchema = boothBase.partial().strict().refine(nonEmpty, { message: "Nothing to update" });

var assignSchema = z.object({
  exhibitorId: z.string().regex(OID_RE, "Invalid exhibitorId"),
}).strict();

var speakerSchema = z.object({
  name: shortText(2, 100),
  bio: longText(500).optional(),
  company: shortText(2, 100).optional(),
}).strict();

var sessionBase = z.object({
  title: shortText(3, 150),
  description: longText(2000),
  topic: shortText(2, 100),
  speaker: speakerSchema,
  location: shortText(1, 100),                                   // room / hall name
  startTime: isoDateTime,
  endTime: isoDateTime,
  capacity: z.number().int().min(1).max(100000).nullable(),      // null = no limit
});
var timesOk = function (d) { return !d.startTime || !d.endTime || d.endTime > d.startTime; };
var timesMsg = { message: "endTime must be after startTime", path: ["endTime"] };

var createSessionSchema = sessionBase
  .partial({ description: true, capacity: true })                     // everything else is required
  .strict()
  .refine(timesOk, timesMsg);
var updateSessionSchema = sessionBase
  .partial()
  .strict()
  .refine(nonEmpty, { message: "Nothing to update" })
  .refine(timesOk, timesMsg);

var listQuerySchema = z.object({
  page: z.coerce.number().int().min(1).max(100000).default(1),
  limit: z.coerce.number().int().min(1).max(50).default(20),
  status: z.enum(EXPO_STATUSES).optional(),
});

/* ================= LOADERS ================= */
// loads the expo from :id and puts it in req.expo (404 if missing)
async function withExpo(req, res, next) {
  try {
    var expo = await expos.findOne({ _id: new ObjectId(req.params.id) });
    if (!expo) return res.status(404).json({ Message: "Expo not found" });
    req.expo = expo;
    next();
  } catch (error) {
    return serverError(res, error);
  }
}

// company name of an exhibitor: latest approved request, else the name given at registration
async function companyOf(user) {
  var r = await exhibitorReqs.findOne(
    { userId: user._id, status: "approved" },
    { sort: { createdAt: -1 }, projection: { companyName: 1 } }
  );
  return (r && r.companyName) || user.companyName || null;
}

// ==========================================
// ORGANIZER DASHBOARD APIs
// ==========================================

/* ================= DASHBOARD SUMMARY ================= */
// GET /organizer/dashboard/summary
// API Name : Dashboard Summary
// Purpose  : Returns Organizer dashboard statistics (expos by status, pending requests, exhibitors, booths, upcoming sessions).
// Role     : Organizer / Admin (Bearer token)
router.get("/dashboard/summary", async function (req, res) {
  try {
    var now = new Date();
    var results = await Promise.all([
      expos.aggregate([{ $group: { _id: "$status", count: { $sum: 1 } } }]).toArray(),
      exhibitorReqs.countDocuments({ status: "pending" }),
      users.countDocuments({ role: "Exhibitor", status: "active" }),
      booths.countDocuments({}),
      booths.countDocuments({ exhibitorId: { $ne: null } }),
      sessions.countDocuments({ startTime: { $gte: now } }),
    ]);
    var byStatus = {};
    EXPO_STATUSES.forEach(function (s) { byStatus[s] = 0; });
    results[0].forEach(function (r) { byStatus[r._id] = r.count; });
    return res.json({
      Expos: byStatus,
      PendingExhibitorRequests: results[1],
      ActiveExhibitors: results[2],
      Booths: { total: results[3], assigned: results[4], available: results[3] - results[4] },
      UpcomingSessions: results[5],
      GeneratedAt: now,
    });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// EXPO MANAGEMENT APIs
// ==========================================

/* ================= EXPO MANAGEMENT ================= */

// ---------- Create expo ----------
// POST /organizer/expos
// API Name : Create Expo
// Purpose  : Creates a new expo in 'draft' status.
// Role     : Organizer / Admin (Bearer token)
router.post("/expos", validate(createExpoSchema), async function (req, res) {
  try {
    var input = req.body;
    var now = new Date();
    var doc = {
      title: input.title,
      description: input.description || "",
      theme: input.theme || "",
      location: input.location,
      startDate: input.startDate,
      endDate: input.endDate,
      floorPlan: input.floorPlan || DEFAULT_FLOOR_PLAN,
      status: "draft",                                   // organizer publishes it later with PATCH
      createdBy: new ObjectId(req.user.id),
      createdAt: now,
      updatedAt: now,
    };
    var r = await expos.insertOne(doc);
    doc._id = r.insertedId;
    return res.status(201).json({ Message: "Expo created", Expo: doc });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- List expos (?page=1&limit=20&status=published) ----------
// GET /organizer/expos
// API Name : List Expos
// Purpose  : Paginated list of expos (?page=&limit=&status=).
// Role     : Organizer / Admin (Bearer token)
router.get("/expos", async function (req, res) {
  try {
    var q = listQuerySchema.safeParse(req.query);
    if (!q.success) return res.status(400).json({ Message: "Invalid query", Errors: q.error.issues.map(function (i) { return i.message; }) });
    var filter = q.data.status ? { status: q.data.status } : {};
    var total = await expos.countDocuments(filter);
    var list = await expos.find(filter)
      .sort({ startDate: -1 })
      .skip((q.data.page - 1) * q.data.limit)
      .limit(q.data.limit)
      .toArray();
    return res.json({ Page: q.data.page, Limit: q.data.limit, Total: total, Expos: list });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- One expo (with counts) ----------
// GET /organizer/expos/:id
// API Name : Get Expo
// Purpose  : Returns one expo with booth, assigned-booth and session counts.
// Role     : Organizer / Admin (Bearer token)
router.get("/expos/:id", withExpo, async function (req, res) {
  try {
    var counts = await Promise.all([
      booths.countDocuments({ expoId: req.expo._id }),
      booths.countDocuments({ expoId: req.expo._id, exhibitorId: { $ne: null } }),
      sessions.countDocuments({ expoId: req.expo._id }),
    ]);
    return res.json({ Expo: req.expo, Booths: counts[0], BoothsAssigned: counts[1], Sessions: counts[2] });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Edit expo (send only the fields that change) ----------
// PATCH /organizer/expos/:id
// API Name : Update Expo
// Purpose  : Edits expo fields; checks existing sessions and booths still fit the new dates / floor plan.
// Role     : Organizer / Admin (Bearer token)
router.patch("/expos/:id", validate(updateExpoSchema), withExpo, async function (req, res) {
  try {
    var cur = req.expo;
    var d = defined(req.body);
    var start = d.startDate || cur.startDate;
    var end = d.endDate || cur.endDate;
    if (end <= start) return res.status(400).json({ Message: "endDate must be after startDate" });

    // dates must still contain every existing session
    if (d.startDate || d.endDate) {
      var outside = await sessions.countDocuments({
        expoId: cur._id,
        $or: [{ startTime: { $lt: start } }, { endTime: { $gt: end } }],
      });
      if (outside > 0) return res.status(409).json({ Message: outside + " session(s) fall outside the new dates. Move them first." });
    }
    // floor plan must still contain every existing booth
    if (d.floorPlan) {
      var tooBig = await booths.countDocuments({
        expoId: cur._id,
        $or: [
          { $expr: { $gt: [{ $add: ["$x", "$width"] }, d.floorPlan.width] } },
          { $expr: { $gt: [{ $add: ["$y", "$height"] }, d.floorPlan.height] } },
        ],
      });
      if (tooBig > 0) return res.status(409).json({ Message: tooBig + " booth(s) do not fit in the new floor plan." });
    }

    var set = Object.assign({}, d, { updatedAt: new Date(), updatedBy: new ObjectId(req.user.id) });
    var updated = unwrap(await expos.findOneAndUpdate({ _id: cur._id }, { $set: set }, { returnDocument: "after" }));
    return res.json({ Message: "Expo updated", Expo: updated });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Delete expo (archive if it has data, otherwise delete) ----------
// DELETE /organizer/expos/:id
// API Name : Delete / Archive Expo
// Purpose  : Archives the expo (status 'cancelled') if it has data, otherwise deletes it with its booths and sessions.
// Role     : Organizer / Admin (Bearer token)
router.delete("/expos/:id", withExpo, async function (req, res) {
  try {
    var expoId = req.expo._id;

    // Check if real users have already used this expo (registrations, bookmarks, visits, booths, applications)
    var counts = await Promise.all([
      registrations.countDocuments({ expoId: expoId }),
      bookmarks.countDocuments({ expoId: expoId }),
      boothVisits.countDocuments({ expoId: expoId }),
      booths.countDocuments({ expoId: expoId, exhibitorId: { $ne: null } }),
      expoApps.countDocuments({ expoId: expoId }),
    ]);
    var deps = {
      registrations: counts[0],
      bookmarks: counts[1],
      boothVisits: counts[2],
      assignedBooths: counts[3],
      applications: counts[4],
    };
    var hasData = counts.some(function (n) { return n > 0; });

    // CASE 1: it has data -> archive only (nothing is deleted)
    if (hasData) {
      if (req.expo.status === "cancelled") {
        return res.status(409).json({ Message: "Expo is already archived" });
      }
      var now = new Date();
      await expos.updateOne(
        { _id: expoId },
        { $set: { status: "cancelled", archivedAt: now, archivedBy: new ObjectId(req.user.id), updatedAt: now } }
      );

      return res.json({
        Message: "Expo has existing data, so it was archived (status: cancelled) and not deleted",
        Action: "archived",
        Dependencies: deps,
      });
    }

    // CASE 2: no data -> safe to delete for good (its own booths and sessions go with it)
    var del = await expos.deleteOne({ _id: expoId });
    if (del.deletedCount !== 1) return res.status(404).json({ Message: "Expo not found" });

    var removed = await Promise.all([
      booths.deleteMany({ expoId: expoId }),
      sessions.deleteMany({ expoId: expoId }),
    ]);
    
    return res.json({ Message: "Expo deleted", Action: "deleted" });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// BOOTH MANAGEMENT APIs
// ==========================================

/* ================= BOOTHS (floor plan) ================= */

// returns null if the booth fits, otherwise { code, msg }
async function checkBoothPlacement(expo, b, excludeId) {
  if (b.x + b.width > expo.floorPlan.width || b.y + b.height > expo.floorPlan.height) {
    return { code: 400, msg: "Booth is outside the floor plan (" + expo.floorPlan.width + " x " + expo.floorPlan.height + ")" };
  }
  var q = { expoId: expo._id };
  if (excludeId) q._id = { $ne: excludeId };
  var others = await booths.find(q).project({ x: 1, y: 1, width: 1, height: 1, boothNumber: 1 }).limit(MAX_BOOTHS_PER_EXPO).toArray();
  for (var i = 0; i < others.length; i++) {
    if (rectsOverlap(b, others[i])) return { code: 409, msg: "Booth overlaps with booth " + others[i].boothNumber };
  }
  return null;
}

var boothView = function (b) {
  return Object.assign({}, b, { status: b.exhibitorId ? "assigned" : "available" });
};

// ---------- Create booth on the floor plan ----------
// POST /organizer/expos/:id/booths
// API Name : Create Booth
// Purpose  : Adds a booth to the expo floor plan (checks size, overlap and booth limit).
// Role     : Organizer / Admin (Bearer token)
router.post("/expos/:id/booths", validate(createBoothSchema), withExpo, async function (req, res) {
  try {
    var input = req.body;
    var count = await booths.countDocuments({ expoId: req.expo._id });
    if (count >= MAX_BOOTHS_PER_EXPO) return res.status(409).json({ Message: "Booth limit reached for this expo" });

    var problem = await checkBoothPlacement(req.expo, input, null);
    if (problem) return res.status(problem.code).json({ Message: problem.msg });

    var now = new Date();
    var doc = {
      expoId: req.expo._id,
      boothNumber: input.boothNumber.toUpperCase(),
      size: input.size,
      price: input.price === undefined ? 0 : input.price,
      notes: input.notes || "",
      x: input.x, y: input.y, width: input.width, height: input.height,
      exhibitorId: null,                                 // null = available
      companyName: null,
      createdAt: now,
      updatedAt: now,
    };
    var r = await booths.insertOne(doc);
    doc._id = r.insertedId;
    
    return res.status(201).json({ Message: "Booth created", Booth: boothView(doc) });
  } catch (error) {
    if (error && error.code === 11000) return res.status(409).json({ Message: "Booth number already exists in this expo" });
    return serverError(res, error);
  }
});

// ---------- List booths of an expo (the floor plan) ----------
// GET /organizer/expos/:id/booths
// API Name : List Booths
// Purpose  : Returns the floor plan and every booth of the expo.
// Role     : Organizer / Admin (Bearer token)
router.get("/expos/:id/booths", withExpo, async function (req, res) {
  try {
    var list = await booths.find({ expoId: req.expo._id }).sort({ boothNumber: 1 }).limit(MAX_BOOTHS_PER_EXPO).toArray();
    return res.json({ FloorPlan: req.expo.floorPlan, Booths: list.map(boothView) });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Edit booth details / position ----------
// PATCH /organizer/expos/:id/booths/:boothId
// API Name : Update Booth
// Purpose  : Edits booth details or position (re-checks floor-plan fit and overlap).
// Role     : Organizer / Admin (Bearer token)
router.patch("/expos/:id/booths/:boothId", validate(updateBoothSchema), withExpo, async function (req, res) {
  try {
    var d = defined(req.body);
    var boothId = new ObjectId(req.params.boothId);
    var cur = await booths.findOne({ _id: boothId, expoId: req.expo._id });
    if (!cur) return res.status(404).json({ Message: "Booth not found" });

    if (d.boothNumber) d.boothNumber = d.boothNumber.toUpperCase();
    var next = {
      x: d.x !== undefined ? d.x : cur.x,
      y: d.y !== undefined ? d.y : cur.y,
      width: d.width !== undefined ? d.width : cur.width,
      height: d.height !== undefined ? d.height : cur.height,
    };
    if (["x", "y", "width", "height"].some(function (k) { return d[k] !== undefined; })) {
      var problem = await checkBoothPlacement(req.expo, next, boothId);
      if (problem) return res.status(problem.code).json({ Message: problem.msg });
    }

    var set = Object.assign({}, d, { updatedAt: new Date() });
    var updated = unwrap(await booths.findOneAndUpdate({ _id: boothId, expoId: req.expo._id }, { $set: set }, { returnDocument: "after" }));
    return res.json({ Message: "Booth updated", Booth: boothView(updated) });
  } catch (error) {
    if (error && error.code === 11000) return res.status(409).json({ Message: "Booth number already exists in this expo" });
    return serverError(res, error);
  }
});

// ---------- Delete booth (must be unassigned) ----------
// DELETE /organizer/expos/:id/booths/:boothId
// API Name : Delete Booth
// Purpose  : Deletes a booth. The booth must be unassigned.
// Role     : Organizer / Admin (Bearer token)
router.delete("/expos/:id/booths/:boothId", withExpo, async function (req, res) {
  try {
    var boothId = new ObjectId(req.params.boothId);
    var del = await booths.findOneAndDelete({ _id: boothId, expoId: req.expo._id, exhibitorId: null });
    var gone = unwrap(del);
    if (!gone) {
      var exists = await booths.findOne({ _id: boothId, expoId: req.expo._id }, { projection: { _id: 1 } });
      if (exists) return res.status(409).json({ Message: "Booth is assigned to an exhibitor. Unassign it first." });
      return res.status(404).json({ Message: "Booth not found" });
    }
    await boothVisits.deleteMany({ boothId: boothId });
    
    return res.json({ Message: "Booth deleted" });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// EXHIBITOR & BOOTH ALLOCATION APIs
// ==========================================

/* ================= EXHIBITORS + BOOTH ALLOCATION ================= */

// ---------- Approved (active) exhibitors, to pick from when assigning a booth ----------
// GET /organizer/exhibitors
// API Name : List Active Exhibitors
// Purpose  : Active Exhibitors to pick from when assigning a booth.
// Role     : Organizer / Admin (Bearer token)
router.get("/exhibitors", async function (req, res) {
  try {
    var list = await users.aggregate([
      { $match: { role: "Exhibitor", status: "active" } },
      { $sort: { name: 1 } },
      { $limit: 200 },
      {
        $lookup: {
          from: "exhibitor_requests",
          let: { uid: "$_id" },
          pipeline: [
            { $match: { $expr: { $and: [{ $eq: ["$userId", "$$uid"] }, { $eq: ["$status", "approved"] }] } } },
            { $sort: { createdAt: -1 } },
            { $limit: 1 },
            { $project: { _id: 0, companyName: 1 } },
          ],
          as: "approved",
        },
      },
      {
        $project: {
          name: 1,
          email: 1,
          companyName: { $ifNull: [{ $arrayElemAt: ["$approved.companyName", 0] }, "$companyName"] },
        },
      },
    ]).toArray();
    return res.json({ Exhibitors: list });
  } catch (error) {
    return serverError(res, error);
  }
});


// ---------- Assign a booth to an exhibitor ----------
// PUT /organizer/expos/:id/booths/:boothId/assign
// API Name : Assign Booth
// Purpose  : Assigns a free booth to an active Exhibitor.
// Role     : Organizer / Admin (Bearer token)
router.put("/expos/:id/booths/:boothId/assign", validate(assignSchema), withExpo, async function (req, res) {
  try {
    var boothId = new ObjectId(req.params.boothId);
    var exhibitor = await users.findOne(
      { _id: new ObjectId(req.body.exhibitorId), role: "Exhibitor", status: "active" },
      { projection: { name: 1, email: 1, companyName: 1 } }
    );
    if (!exhibitor) return res.status(400).json({ Message: "Exhibitor not found or not active" });

    var company = await companyOf(exhibitor);
    // only succeeds if the booth is still free (safe even if two admins click at the same time)
    var b = unwrap(await booths.findOneAndUpdate(
      { _id: boothId, expoId: req.expo._id, exhibitorId: null },
      { $set: { exhibitorId: exhibitor._id, companyName: company, assignedAt: new Date(), updatedAt: new Date() } },
      { returnDocument: "after" }
    ));
    if (!b) {
      var exists = await booths.findOne({ _id: boothId, expoId: req.expo._id }, { projection: { _id: 1 } });
      if (exists) return res.status(409).json({ Message: "Booth is already assigned" });
      return res.status(404).json({ Message: "Booth not found" });
    }
    
    return res.json({ Message: "Booth assigned", Booth: boothView(b) });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Remove the exhibitor from a booth ----------
// DELETE /organizer/expos/:id/booths/:boothId/assign
// API Name : Unassign Booth
// Purpose  : Removes the Exhibitor from a booth so it is free again.
// Role     : Organizer / Admin (Bearer token)
router.delete("/expos/:id/booths/:boothId/assign", withExpo, async function (req, res) {
  try {
    var boothId = new ObjectId(req.params.boothId);
    var before = unwrap(await booths.findOneAndUpdate(
      { _id: boothId, expoId: req.expo._id, exhibitorId: { $ne: null } },
      { $set: { exhibitorId: null, companyName: null, updatedAt: new Date() }, $unset: { assignedAt: "" } },
      { returnDocument: "before" }
    ));
    if (!before) {
      var exists = await booths.findOne({ _id: boothId, expoId: req.expo._id }, { projection: { _id: 1 } });
      if (exists) return res.status(409).json({ Message: "Booth is not assigned" });
      return res.status(404).json({ Message: "Booth not found" });
    }
    
    return res.json({ Message: "Booth is free again" });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// SESSION MANAGEMENT APIs
// ==========================================

/* ================= SCHEDULE (sessions) ================= */

// returns null if OK, otherwise { code, msg }
async function checkSessionRules(expo, s, excludeId) {
  if (s.startTime < expo.startDate || s.endTime > expo.endDate) {
    return { code: 400, msg: "Session must be inside the expo dates" };
  }
  var q = {
    expoId: expo._id,
    startTime: { $lt: s.endTime },
    endTime: { $gt: s.startTime },
    $or: [{ locationKey: s.location.toLowerCase() }, { speakerKey: s.speaker.name.toLowerCase() }],
  };
  if (excludeId) q._id = { $ne: excludeId };
  var clash = await sessions.findOne(q, { projection: { title: 1, locationKey: 1 } });
  if (clash) {
    var sameRoom = clash.locationKey === s.location.toLowerCase();
    return { code: 409, msg: (sameRoom ? "This location is already booked" : "This speaker is already booked") + " at that time by \"" + clash.title + "\"" };
  }
  return null;
}

// ---------- Create session ----------
// POST /organizer/expos/:id/sessions
// API Name : Create Session
// Purpose  : Adds a session to the expo schedule (checks room / speaker clashes and expo dates).
// Role     : Organizer / Admin (Bearer token)
router.post("/expos/:id/sessions", validate(createSessionSchema), withExpo, async function (req, res) {
  try {
    var input = req.body;
    var problem = await checkSessionRules(req.expo, input, null);
    if (problem) return res.status(problem.code).json({ Message: problem.msg });

    var now = new Date();
    var doc = {
      expoId: req.expo._id,
      title: input.title,
      description: input.description || "",
      topic: input.topic,
      speaker: input.speaker,
      location: input.location,
      locationKey: input.location.toLowerCase(),
      speakerKey: input.speaker.name.toLowerCase(),
      startTime: input.startTime,
      endTime: input.endTime,
      capacity: input.capacity === undefined ? null : input.capacity,
      createdAt: now,
      updatedAt: now,
    };
    var r = await sessions.insertOne(doc);
    doc._id = r.insertedId;
    return res.status(201).json({ Message: "Session created", Session: doc });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- List sessions of an expo (schedule, in time order) ----------
// GET /organizer/expos/:id/sessions
// API Name : List Sessions
// Purpose  : Returns the expo schedule in time order.
// Role     : Organizer / Admin (Bearer token)
router.get("/expos/:id/sessions", withExpo, async function (req, res) {
  try {
    var list = await sessions.find({ expoId: req.expo._id }).sort({ startTime: 1 }).limit(1000).toArray();
    return res.json({ Sessions: list });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- One session ----------
// GET /organizer/expos/:id/sessions/:sessionId
// API Name : Get Session
// Purpose  : Returns one session.
// Role     : Organizer / Admin (Bearer token)
router.get("/expos/:id/sessions/:sessionId", withExpo, async function (req, res) {
  try {
    var s = await sessions.findOne({ _id: new ObjectId(req.params.sessionId), expoId: req.expo._id });
    if (!s) return res.status(404).json({ Message: "Session not found" });
    return res.json({ Session: s });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Edit session (time, room, speaker, topic ...) ----------
// PATCH /organizer/expos/:id/sessions/:sessionId
// API Name : Update Session
// Purpose  : Edits a session (time, room, speaker, topic, capacity) with clash checks.
// Role     : Organizer / Admin (Bearer token)
router.patch("/expos/:id/sessions/:sessionId", validate(updateSessionSchema), withExpo, async function (req, res) {
  try {
    var d = defined(req.body);
    var sessionId = new ObjectId(req.params.sessionId);
    var cur = await sessions.findOne({ _id: sessionId, expoId: req.expo._id });
    if (!cur) return res.status(404).json({ Message: "Session not found" });

    var next = {
      startTime: d.startTime || cur.startTime,
      endTime: d.endTime || cur.endTime,
      location: d.location || cur.location,
      speaker: d.speaker || cur.speaker,
    };
    if (next.endTime <= next.startTime) return res.status(400).json({ Message: "endTime must be after startTime" });
    var problem = await checkSessionRules(req.expo, next, sessionId);
    if (problem) return res.status(problem.code).json({ Message: problem.msg });

    if (d.capacity) {
      var regs = await registrations.countDocuments({ sessionId: sessionId });
      if (regs > d.capacity) return res.status(409).json({ Message: regs + " people are already registered. Capacity cannot be lower." });
    }

    var set = Object.assign({}, d, { updatedAt: new Date() });
    if (d.location) set.locationKey = d.location.toLowerCase();
    if (d.speaker) set.speakerKey = d.speaker.name.toLowerCase();
    var updated = unwrap(await sessions.findOneAndUpdate({ _id: sessionId, expoId: req.expo._id }, { $set: set }, { returnDocument: "after" }));
   
    return res.json({ Message: "Session updated", Session: updated });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Delete session ----------
// DELETE /organizer/expos/:id/sessions/:sessionId
// API Name : Delete Session
// Purpose  : Deletes a session together with its registrations and bookmarks.
// Role     : Organizer / Admin (Bearer token)
router.delete("/expos/:id/sessions/:sessionId", withExpo, async function (req, res) {
  try {
    var sessionId = new ObjectId(req.params.sessionId);
    var gone = unwrap(await sessions.findOneAndDelete({ _id: sessionId, expoId: req.expo._id }));
    if (!gone) return res.status(404).json({ Message: "Session not found" });
    await Promise.all([registrations.deleteMany({ sessionId: sessionId }), bookmarks.deleteMany({ sessionId: sessionId })]);
    return res.json({ Message: "Session deleted" });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// EXPO ANALYTICS APIs
// ==========================================

/* ================= ANALYTICS ================= */
// Poll this endpoint every few seconds from the dashboard for "real-time" numbers.
// GET /organizer/expos/:id/analytics
// API Name : Expo Analytics
// Purpose  : Booth, engagement, session-popularity and booth-traffic numbers for one expo.
// Role     : Organizer / Admin (Bearer token)
router.get("/expos/:id/analytics", withExpo, async function (req, res) {
  try {
    var expoId = req.expo._id;
    var perSession = function (col) {
      return col.aggregate([
        { $match: { expoId: expoId, sessionId: { $ne: null } } },
        { $group: { _id: "$sessionId", count: { $sum: 1 } } },
      ]).toArray();
    };
    var r = await Promise.all([
      booths.countDocuments({ expoId: expoId }),
      booths.countDocuments({ expoId: expoId, exhibitorId: { $ne: null } }),
      sessions.find({ expoId: expoId }).project({ title: 1, capacity: 1 }).limit(1000).toArray(),
      perSession(registrations),
      perSession(bookmarks),
      registrations.countDocuments({ expoId: expoId, sessionId: null }),
      registrations.aggregate([{ $match: { expoId: expoId } }, { $group: { _id: "$userId" } }, { $count: "n" }]).toArray(),
      bookmarks.countDocuments({ expoId: expoId }),
      boothVisits.countDocuments({ expoId: expoId }),
      boothVisits.aggregate([
        { $match: { expoId: expoId } },
        { $group: { _id: "$boothId", visits: { $sum: 1 } } },
        { $sort: { visits: -1 } },
        { $limit: 10 },
      ]).toArray(),
    ]);

    var regMap = {}, bmMap = {}, sessionRegTotal = 0;
    r[3].forEach(function (x) { regMap[String(x._id)] = x.count; sessionRegTotal += x.count; });
    r[4].forEach(function (x) { bmMap[String(x._id)] = x.count; });

    var popularity = r[2].map(function (s) {
      var reg = regMap[String(s._id)] || 0;
      return {
        sessionId: s._id,
        title: s.title,
        registrations: reg,
        bookmarks: bmMap[String(s._id)] || 0,
        capacity: s.capacity || null,
        fillRatePercent: s.capacity ? Math.round((reg / s.capacity) * 100) : null,
      };
    }).sort(function (a, b) { return b.registrations - a.registrations || b.bookmarks - a.bookmarks; }).slice(0, 10);

    var topBoothIds = r[9].map(function (x) { return x._id; });
    var topBooths = topBoothIds.length
      ? await booths.find({ _id: { $in: topBoothIds } }).project({ boothNumber: 1, companyName: 1 }).toArray()
      : [];
    var boothInfo = {};
    topBooths.forEach(function (b) { boothInfo[String(b._id)] = b; });
    var boothTraffic = r[9].map(function (x) {
      var b = boothInfo[String(x._id)] || {};
      return { boothId: x._id, boothNumber: b.boothNumber || null, companyName: b.companyName || null, visits: x.visits };
    });

    var uniqueAttendees = r[6].length ? r[6][0].n : 0;
    return res.json({
      Expo: { id: expoId, title: req.expo.title, status: req.expo.status },
      Booths: { total: r[0], assigned: r[1], available: r[0] - r[1] },
      Engagement: {
        uniqueAttendees: uniqueAttendees,
        expoRegistrations: r[5],
        sessionRegistrations: sessionRegTotal,
        bookmarks: r[7],
        boothVisits: r[8],
        avgSessionRegistrationsPerAttendee: uniqueAttendees ? Math.round((sessionRegTotal / uniqueAttendees) * 100) / 100 : 0,
      },
      SessionPopularity: popularity,
      BoothTraffic: boothTraffic,
      GeneratedAt: new Date(),
    });
  } catch (error) {
    return serverError(res, error);
  }
});

/* ================= EXTRA CONFIG + VALIDATION ================= */
var APPLICATION_STATUSES = ["pending", "approved", "rejected"];
var SUPPORT_STATUSES = ["open", "in_progress", "resolved"];

// page and limit are shared by all list routes
var pageFields = {
  page: z.coerce.number().int().min(1).max(100000).default(1),
  limit: z.coerce.number().int().min(1).max(50).default(20),
};
var applicationQuerySchema = z.object(Object.assign({}, pageFields, { status: z.enum(APPLICATION_STATUSES).optional() }));
var reportQuerySchema = z.object(Object.assign({}, pageFields, { status: z.enum(EXPO_STATUSES).optional() }));
var inboxQuerySchema = z.object(Object.assign({}, pageFields, { unread: z.enum(["true", "false"]).optional() }));
var feedbackQuerySchema = z.object(Object.assign({}, pageFields, { role: z.enum(["Attendee", "Exhibitor"]).optional() }));
var supportQuerySchema = z.object(Object.assign({}, pageFields, { status: z.enum(SUPPORT_STATUSES).optional() }));
var supportStatusSchema = z.object({ status: z.enum(SUPPORT_STATUSES) }).strict();

// Validates req.query. On error it sends 400 and returns null.
function parseQuery(schema, req, res) {
  var q = schema.safeParse(req.query);
  if (!q.success) {
    res.status(400).json({ Message: "Invalid query", Errors: q.error.issues.map(function (i) { return i.message; }) });
    return null;
  }
  return q.data;
}

// If the email fails, the API should not fail
var safeEmail = function (to, subject, body) {
  try { Promise.resolve(sendemail(to, subject, body)).catch(function () { }); } catch (e) { }
};

// ==========================================
// EXHIBITOR APPROVAL APIs (become an Exhibitor)
// ==========================================

/* ================= EXHIBITOR APPLICATIONS (tracker 23, 24, 25) ================= */

// ---------- List applications (?status=pending&page=1&limit=20) ----------
// GET /organizer/exhibitor-applications
// API Name : List Exhibitor Applications
// Purpose  : Lists users who applied to become Exhibitors (?status=&page=&limit=).
// Role     : Organizer / Admin (Bearer token)
router.get("/exhibitor-applications", async function (req, res) {
  try {
    var q = parseQuery(applicationQuerySchema, req, res);
    if (!q) return;
    var match = q.status ? { status: q.status } : {};
    var total = await exhibitorReqs.countDocuments(match);
    var list = await exhibitorReqs.aggregate([
      { $match: match },
      { $sort: { createdAt: -1 } },
      { $skip: (q.page - 1) * q.limit },
      { $limit: q.limit },
      { $lookup: { from: "users", localField: "userId", foreignField: "_id", as: "user" } },
      { $unwind: { path: "$user", preserveNullAndEmptyArrays: true } },
      {
        $project: {                                       // password is never returned
          companyName: 1, status: 1, createdAt: 1, reviewedAt: 1, userId: 1,
          name: "$user.name", email: "$user.email",
        },
      },
    ]).toArray();
    return res.json({ Page: q.page, Limit: q.limit, Total: total, Applications: list });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Approve or reject (shared code) ----------
async function reviewApplication(req, res, newStatus) {
  try {
    // only a pending request can be reviewed (safe if two admins click together)
    var doc = unwrap(await exhibitorReqs.findOneAndUpdate(
      { _id: new ObjectId(req.params.requestId), status: "pending" },
      { $set: { status: newStatus, reviewedBy: new ObjectId(req.user.id), reviewedAt: new Date() } },
      { returnDocument: "after" }
    ));
    if (!doc) return res.status(404).json({ Message: "Pending application not found" });

    if (newStatus === "approved") {
      await users.updateOne({ _id: doc.userId }, { $set: { role: "Exhibitor" } });
    }
    var u = await users.findOne({ _id: doc.userId }, { projection: { email: 1 } });
    if (u) safeEmail(u.email, "Exhibitor Request " + newStatus, "Your exhibitor request has been " + newStatus + ".");

    return res.json({ Message: "Application " + newStatus, Status: newStatus });
  } catch (error) {
    return serverError(res, error);
  }
}
// PATCH /organizer/exhibitor-applications/:requestId/approve
// API Name : Approve Exhibitor Application
// Purpose  : Approves a pending request, sets the user's role to Exhibitor and emails the user.
// Role     : Organizer / Admin (Bearer token)
router.patch("/exhibitor-applications/:requestId/approve", function (req, res) { return reviewApplication(req, res, "approved"); });
// PATCH /organizer/exhibitor-applications/:requestId/reject
// API Name : Reject Exhibitor Application
// Purpose  : Rejects a pending request and emails the user.
// Role     : Organizer / Admin (Bearer token)
router.patch("/exhibitor-applications/:requestId/reject", function (req, res) { return reviewApplication(req, res, "rejected"); });

// ==========================================
// EXPO APPLICATION APIs (Exhibitors applying for an expo)
// ==========================================

/* ================= EXPO APPLICATIONS (exhibitors applying for an expo) ================= */
// Folder where exhibitor.js saves the application documents (same folder, private)
var EXHIBITOR_DOC_DIR = path.join(__dirname, "..", "uploads", "exhibitor-docs");

var expoApplicationQuerySchema = z.object(Object.assign({}, pageFields, {
  status: z.enum(APPLICATION_STATUSES).optional(),
  expoId: z.string().regex(OID_RE, "Invalid expoId").optional(),
}));

// ---------- List expo applications (?expoId=...&status=pending&page=1&limit=20) ----------
// GET /organizer/expo-applications
// API Name : List Expo Applications
// Purpose  : Lists Exhibitor applications for expos (?expoId=&status=&page=&limit=).
// Role     : Organizer / Admin (Bearer token)
router.get("/expo-applications", async function (req, res) {
  try {
    var q = parseQuery(expoApplicationQuerySchema, req, res);
    if (!q) return;
    var match = {};
    if (q.status) match.status = q.status;
    if (q.expoId) match.expoId = new ObjectId(q.expoId);
    var r = await Promise.all([
      expoApps.countDocuments(match),
      expoApps.aggregate([
        { $match: match },
        { $sort: { createdAt: -1 } },
        { $skip: (q.page - 1) * q.limit },
        { $limit: q.limit },
        { $lookup: { from: "users", localField: "userId", foreignField: "_id", as: "user" } },
        { $unwind: { path: "$user", preserveNullAndEmptyArrays: true } },
        { $lookup: { from: "expos", localField: "expoId", foreignField: "_id", as: "expo" } },
        { $unwind: { path: "$expo", preserveNullAndEmptyArrays: true } },
        {
          $project: {                                       // password and stored file names are never returned
            companyName: 1, message: 1, status: 1, createdAt: 1, reviewedAt: 1, userId: 1, expoId: 1,
            name: "$user.name", email: "$user.email", expoTitle: "$expo.title",
            documents: {
              $map: {
                input: { $ifNull: ["$documents", []] }, as: "d",
                in: { id: "$$d._id", originalName: "$$d.originalName", mime: "$$d.mime", size: "$$d.size", uploadedAt: "$$d.uploadedAt" },
              },
            },
          },
        },
      ]).toArray(),
    ]);
    return res.json({ Page: q.page, Limit: q.limit, Total: r[0], Applications: r[1] });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Approve or reject an expo application (shared code) ----------
async function reviewExpoApplication(req, res, newStatus) {
  try {
    // only a pending application can be reviewed (safe if two admins click together)
    var doc = unwrap(await expoApps.findOneAndUpdate(
      { _id: new ObjectId(req.params.applicationId), status: "pending" },
      { $set: { status: newStatus, reviewedBy: new ObjectId(req.user.id), reviewedAt: new Date(), updatedAt: new Date() } },
      { returnDocument: "after" }
    ));
    if (!doc) return res.status(404).json({ Message: "Pending application not found" });

    var r = await Promise.all([
      users.findOne({ _id: doc.userId }, { projection: { email: 1 } }),
      expos.findOne({ _id: doc.expoId }, { projection: { title: 1 } }),
    ]);
    if (r[0]) {
      safeEmail(r[0].email, "Expo Application " + newStatus,
        "Your application for the expo \"" + (r[1] ? r[1].title : "") + "\" has been " + newStatus + ".");
    }
    
    return res.json({ Message: "Application " + newStatus, Status: newStatus });
  } catch (error) {
    return serverError(res, error);
  }
}
// PATCH /organizer/expo-applications/:applicationId/approve
// API Name : Approve Expo Application
// Purpose  : Approves a pending expo application and emails the Exhibitor.
// Role     : Organizer / Admin (Bearer token)
router.patch("/expo-applications/:applicationId/approve", function (req, res) { return reviewExpoApplication(req, res, "approved"); });
// PATCH /organizer/expo-applications/:applicationId/reject
// API Name : Reject Expo Application
// Purpose  : Rejects a pending expo application and emails the Exhibitor.
// Role     : Organizer / Admin (Bearer token)
router.patch("/expo-applications/:applicationId/reject", function (req, res) { return reviewExpoApplication(req, res, "rejected"); });

// ---------- Download one document of an application ----------
// GET /organizer/expo-applications/:applicationId/documents/:docId
// API Name : Download Application Document
// Purpose  : Downloads one document uploaded with an expo application.
// Role     : Organizer / Admin (Bearer token)
router.get("/expo-applications/:applicationId/documents/:docId", async function (req, res) {
  try {
    var app = await expoApps.findOne({ _id: new ObjectId(req.params.applicationId) }, { projection: { documents: 1 } });
    if (!app) return res.status(404).json({ Message: "Application not found" });
    var d = (app.documents || []).find(function (x) { return String(x._id) === req.params.docId; });
    if (!d) return res.status(404).json({ Message: "Document not found" });
    var file = path.join(EXHIBITOR_DOC_DIR, path.basename(d.storedName));    // basename keeps the path inside the folder
    res.setHeader("X-Content-Type-Options", "nosniff");
    return res.download(file, d.originalName, function (err) {
      if (err && !res.headersSent) res.status(404).json({ Message: "File not found" });
    });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// EXHIBITOR DETAILS & REMOVAL APIs
// ==========================================

/* ================= EXHIBITOR DETAILS + REMOVE (tracker 22, 26) ================= */

// ---------- One exhibitor: profile, application history, booths in all expos ----------
// GET /organizer/exhibitors/:exhibitorId
// API Name : Exhibitor Details
// Purpose  : One Exhibitor: profile, application history and booths in all expos.
// Role     : Organizer / Admin (Bearer token)
router.get("/exhibitors/:exhibitorId", async function (req, res) {
  try {
    var uid = new ObjectId(req.params.exhibitorId);
    var user = await users.findOne(
      { _id: uid, role: "Exhibitor" },
      { projection: { password: 0, failedAttempts: 0, lockUntil: 0 } }     // never return the password
    );
    if (!user) return res.status(404).json({ Message: "Exhibitor not found" });

    var r = await Promise.all([
      exhibitorReqs.find({ userId: uid }).sort({ createdAt: -1 }).limit(20).toArray(),
      booths.aggregate([
        { $match: { exhibitorId: uid } },
        { $limit: 100 },
        { $lookup: { from: "expos", localField: "expoId", foreignField: "_id", as: "expo" } },
        { $unwind: { path: "$expo", preserveNullAndEmptyArrays: true } },
        { $project: { boothNumber: 1, size: 1, expoId: 1, expoTitle: "$expo.title" } },
      ]).toArray(),
    ]);
    return res.json({ Exhibitor: user, Applications: r[0], Booths: r[1] });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Remove an exhibitor from ONE expo ----------

// DELETE /organizer/expos/:id/exhibitors/:exhibitorId
// API Name : Remove Exhibitor From Expo
// Purpose  : Frees every booth the Exhibitor holds in this expo.
// Role     : Organizer / Admin (Bearer token)
router.delete("/expos/:id/exhibitors/:exhibitorId", withExpo, async function (req, res) {
  try {
    var uid = new ObjectId(req.params.exhibitorId);
    var mine = await booths.find({ expoId: req.expo._id, exhibitorId: uid }).project({ boothNumber: 1 }).limit(MAX_BOOTHS_PER_EXPO).toArray();
    if (mine.length === 0) return res.status(404).json({ Message: "This exhibitor has no booth in this expo" });

    await booths.updateMany(
      { expoId: req.expo._id, exhibitorId: uid },
      { $set: { exhibitorId: null, companyName: null, updatedAt: new Date() }, $unset: { assignedAt: "" } }
    );
    return res.json({ Message: "Exhibitor removed from this expo", BoothsFreed: mine.length });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// BOOTH DETAILS API
// ==========================================

/* ================= BOOTH DETAILS (tracker 29) ================= */
// GET /organizer/expos/:id/booths/:boothId
// API Name : Booth Details
// Purpose  : One booth with its Exhibitor and visit count.
// Role     : Organizer / Admin (Bearer token)
router.get("/expos/:id/booths/:boothId", withExpo, async function (req, res) {
  try {
    var b = await booths.findOne({ _id: new ObjectId(req.params.boothId), expoId: req.expo._id });
    if (!b) return res.status(404).json({ Message: "Booth not found" });

    var exhibitor = null;
    if (b.exhibitorId) {
      exhibitor = await users.findOne({ _id: b.exhibitorId }, { projection: { name: 1, email: 1 } });
    }
    var visits = await boothVisits.countDocuments({ boothId: b._id });
    return res.json({ Booth: boothView(b), Exhibitor: exhibitor, Visits: visits });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// REPORT APIs
// ==========================================

/* ================= REPORTS (tracker 41) ================= */
// One row per expo. Counts are grouped in the database, so it stays fast.
// GET /organizer/reports
// API Name : Expo Reports
// Purpose  : One summary row per expo (booths, sessions, registrations, bookmarks, visits).
// Role     : Organizer / Admin (Bearer token)
router.get("/reports", async function (req, res) {
  try {
    var q = parseQuery(reportQuerySchema, req, res);
    if (!q) return;
    var filter = q.status ? { status: q.status } : {};
    var total = await expos.countDocuments(filter);
    var list = await expos.find(filter)
      .sort({ startDate: -1 })
      .skip((q.page - 1) * q.limit)
      .limit(q.limit)
      .project({ title: 1, status: 1, startDate: 1, endDate: 1 })
      .toArray();
    var ids = list.map(function (e) { return e._id; });

    // number of documents per expo, for one collection
    var countBy = function (col, extra) {
      return col.aggregate([
        { $match: Object.assign({ expoId: { $in: ids } }, extra || {}) },
        { $group: { _id: "$expoId", n: { $sum: 1 } } },
      ]).toArray();
    };
    var r = await Promise.all([
      countBy(booths),                                   // 0 total booths
      countBy(booths, { exhibitorId: { $ne: null } }),   // 1 assigned booths
      countBy(sessions),                                 // 2 sessions
      countBy(registrations, { sessionId: null }),       // 3 expo registrations
      countBy(registrations, { sessionId: { $ne: null } }), // 4 session registrations
      countBy(bookmarks),                                // 5 bookmarks
      countBy(boothVisits),                              // 6 booth visits
    ]);
    var maps = r.map(function (rows) {
      var m = {};
      rows.forEach(function (x) { m[String(x._id)] = x.n; });
      return m;
    });

    var rows = list.map(function (e) {
      var k = String(e._id);
      var totalBooths = maps[0][k] || 0;
      var assigned = maps[1][k] || 0;
      return {
        expoId: e._id,
        title: e.title,
        status: e.status,
        startDate: e.startDate,
        endDate: e.endDate,
        booths: { total: totalBooths, assigned: assigned, available: totalBooths - assigned },
        sessions: maps[2][k] || 0,
        expoRegistrations: maps[3][k] || 0,
        sessionRegistrations: maps[4][k] || 0,
        bookmarks: maps[5][k] || 0,
        boothVisits: maps[6][k] || 0,
      };
    });
    return res.json({ Page: q.page, Limit: q.limit, Total: total, Report: rows, GeneratedAt: new Date() });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// INBOX / MESSAGE APIs
// ==========================================

/* ================= INBOX (tracker 42) ================= */

// ---------- Messages sent to organizers (?unread=true) ----------
// GET /organizer/inbox
// API Name : Organizer Inbox
// Purpose  : Messages sent to this Organizer or to all organizers (?unread=true).
// Role     : Organizer / Admin (Bearer token)
router.get("/inbox", async function (req, res) {
  try {
    var q = parseQuery(inboxQuerySchema, req, res);
    if (!q) return;
    var me = new ObjectId(req.user.id);
    var mine = { toUserId: { $in: [me, null] } };         // sent to me, or to any organizer
    var filter = q.unread === "true" ? Object.assign({}, mine, { readAt: null }) : mine;

    var r = await Promise.all([
      messages.countDocuments(filter),
      messages.countDocuments(Object.assign({}, mine, { readAt: null })),
      messages.aggregate([
        { $match: filter },
        { $sort: { createdAt: -1 } },
        { $skip: (q.page - 1) * q.limit },
        { $limit: q.limit },
        { $lookup: { from: "users", localField: "fromUserId", foreignField: "_id", as: "sender" } },
        { $unwind: { path: "$sender", preserveNullAndEmptyArrays: true } },
        {
          $project: {
            subject: 1, body: 1, createdAt: 1, readAt: 1, fromUserId: 1,
            fromName: "$sender.name", fromEmail: "$sender.email", fromRole: "$sender.role",
          },
        },
      ]).toArray(),
    ]);
    return res.json({ Page: q.page, Limit: q.limit, Total: r[0], Unread: r[1], Messages: r[2] });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Mark one message as read ----------
// PATCH /organizer/inbox/:messageId/read
// API Name : Mark Message As Read
// Purpose  : Marks one inbox message as read.
// Role     : Organizer / Admin (Bearer token)
router.patch("/inbox/:messageId/read", async function (req, res) {
  try {
    var me = new ObjectId(req.user.id);
    var m = await messages.findOne(
      { _id: new ObjectId(req.params.messageId), toUserId: { $in: [me, null] } },
      { projection: { readAt: 1 } }
    );
    if (!m) return res.status(404).json({ Message: "Message not found" });
    if (!m.readAt) await messages.updateOne({ _id: m._id, readAt: null }, { $set: { readAt: new Date() } });
    return res.json({ Message: "Marked as read" });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// FEEDBACK APIs
// ==========================================

/* ================= FEEDBACK (tracker 43) ================= */
// GET /organizer/feedback
// API Name : List Feedback
// Purpose  : Feedback sent by Attendees and Exhibitors (?role=&page=&limit=).
// Role     : Organizer / Admin (Bearer token)
router.get("/feedback", async function (req, res) {
  try {
    var q = parseQuery(feedbackQuerySchema, req, res);
    if (!q) return;
    var filter = q.role ? { role: q.role } : {};
    var r = await Promise.all([
      feedback.countDocuments(filter),
      feedback.aggregate([
        { $match: filter },
        { $sort: { createdAt: -1 } },
        { $skip: (q.page - 1) * q.limit },
        { $limit: q.limit },
        { $lookup: { from: "users", localField: "userId", foreignField: "_id", as: "user" } },
        { $unwind: { path: "$user", preserveNullAndEmptyArrays: true } },
        {
          $project: {
            message: 1, rating: 1, role: 1, createdAt: 1, userId: 1,
            name: "$user.name", email: "$user.email",
          },
        },
      ]).toArray(),
    ]);
    return res.json({ Page: q.page, Limit: q.limit, Total: r[0], Feedback: r[1] });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// SUPPORT REQUEST APIs
// ==========================================

/* ================= SUPPORT REQUESTS (tracker 44, 45) ================= */

// ---------- List support requests (?status=open) ----------
// GET /organizer/support-requests
// API Name : List Support Requests
// Purpose  : Support requests from users (?status=&page=&limit=).
// Role     : Organizer / Admin (Bearer token)
router.get("/support-requests", async function (req, res) {
  try {
    var q = parseQuery(supportQuerySchema, req, res);
    if (!q) return;
    var filter = q.status ? { status: q.status } : {};
    var r = await Promise.all([
      supportRequests.countDocuments(filter),
      supportRequests.aggregate([
        { $match: filter },
        { $sort: { createdAt: -1 } },
        { $skip: (q.page - 1) * q.limit },
        { $limit: q.limit },
        { $lookup: { from: "users", localField: "userId", foreignField: "_id", as: "user" } },
        { $unwind: { path: "$user", preserveNullAndEmptyArrays: true } },
        {
          $project: {
            subject: 1, message: 1, status: 1, createdAt: 1, updatedAt: 1, userId: 1,
            name: "$user.name", email: "$user.email",
          },
        },
      ]).toArray(),
    ]);
    return res.json({ Page: q.page, Limit: q.limit, Total: r[0], SupportRequests: r[1] });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Change status: open / in_progress / resolved ----------
// PATCH /organizer/support-requests/:supportId/status
// API Name : Update Support Request Status
// Purpose  : Sets a support request to open / in_progress / resolved.
// Role     : Organizer / Admin (Bearer token)
router.patch("/support-requests/:supportId/status", validate(supportStatusSchema), async function (req, res) {
  try {
    var now = new Date();
    var doc = unwrap(await supportRequests.findOneAndUpdate(
      { _id: new ObjectId(req.params.supportId) },
      {
        $set: {
          status: req.body.status,
          updatedAt: now,
          updatedBy: new ObjectId(req.user.id),
          resolvedAt: req.body.status === "resolved" ? now : null,
        },
      },
      { returnDocument: "after" }
    ));
    if (!doc) return res.status(404).json({ Message: "Support request not found" });
    return res.json({ Message: "Status updated", Status: doc.status });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// USER & EXHIBITOR-ROLE MANAGEMENT APIs  (moved from auth.js)
// ==========================================
// These routes were in auth.js. Their code is unchanged; the role check is now done
// once for the whole router by router.use(auth("Organizer", "Admin")) at the top.

// Admin: list Exhibitor requests.


// GET /organizer/exhibitor-requests
// API Name : List Exhibitor Requests (moved from auth.js)
// Purpose  : Lists Exhibitor requests (?status=pending|approved|rejected). Older equivalent of GET /exhibitor-applications.
// Role     : Organizer / Admin (Bearer token)
router.get(
  "/exhibitor-requests",
  async function (req, res) {

    try {

      var allowed = [
        "pending",
        "approved",
        "rejected",
      ];

      var filter =
        allowed.indexOf(req.query.status) !== -1
          ? { status: req.query.status }
          : {};

      var list = await exhibitorReqs
        .find(filter)
        .sort({ createdAt: -1 })
        .limit(100)
        .toArray();

      return res.json(list);

    } catch (error) {
      return serverError(res, error);
    }
  }
);


// Admin: approve or reject Exhibitor request.

async function reviewRequest(req, res, newStatus) {

  try {

    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({
        Message: "Invalid id",
      });
    }

    var result = await exhibitorReqs.findOneAndUpdate(
      {
        _id: new ObjectId(req.params.id),
        status: "pending",
      },
      {
        $set: {
          status: newStatus,
          reviewedBy: new ObjectId(req.user.id),
          reviewedAt: new Date(),
        },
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
      return res.status(404).json({
        Message: "Pending request not found",
      });
    }

    if (newStatus === "approved") {

      await users.updateOne(
        { _id: doc.userId },
        {
          $set: {
            role: "Exhibitor",
          },
        }
      );
    }

    var user = await users.findOne({
      _id: doc.userId,
    });

    if (user) {

      await safeEmail(
        user.email,
        "Exhibitor Request " + newStatus,
        "Your exhibitor request has been " + newStatus + "."
      );
    }

    return res.json({
      Message: "Request " + newStatus,
    });

  } catch (error) {
    return serverError(res, error);
  }
}

//Role Approved as an Exhibitor
// PUT /organizer/exhibitor-requests-approve/:id
// API Name : Approve Exhibitor Request (moved from auth.js)
// Purpose  : Approves a pending request and sets the user's role to Exhibitor. Older equivalent of PATCH /exhibitor-applications/:requestId/approve.
// Role     : Organizer / Admin (Bearer token)
router.put(
  "/exhibitor-requests-approve/:id",
  function (req, res) {
    return reviewRequest(req, res, "approved");
  }
);

// Role Rejected as an Exhibitor 
// PUT /organizer/exhibitor-requests-reject/:id
// API Name : Reject Exhibitor Request (moved from auth.js)
// Purpose  : Rejects a pending request. Older equivalent of PATCH /exhibitor-applications/:requestId/reject.
// Role     : Organizer / Admin (Bearer token)
router.put(
  "/exhibitor-requests-reject/:id",
  function (req, res) {
    return reviewRequest(req, res, "rejected");
  }
);

// Role Changed of Any Exhibitor

// PUT /organizer/exhibitors-role-change/:id
// API Name : Remove Exhibitor Role (moved from auth.js)
// Purpose  : Changes an Exhibitor's role back to Attendee.
// Role     : Organizer / Admin (Bearer token)
router.put(
  "/exhibitors-role-change/:id",
  async function (req, res) {
    try {

      if (!ObjectId.isValid(req.params.id)) {
        return res.status(400).json({
          message: "Invalid user ID"
        });
      }

      var result = await users.updateOne(
        {
          _id: new ObjectId(req.params.id),
          role: "Exhibitor"
        },
        {
          $set: {
            role: "Attendee"
          }
        }
      );

      if (result.matchedCount === 0) {
        return res.status(404).json({
          message: "Exhibitor not found"
        });
      }

      return res.json({
        message: "Exhibitor role removed successfully",
        newRole: "Attendee"
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);


/* ================= ADMIN ROUTES ================= */

// GET /organizer/dashboard
// API Name : Admin Dashboard Check (moved from auth.js)
// Purpose  : Placeholder that returns a static message. Real statistics: GET /dashboard/summary.
// Role     : Organizer / Admin (Bearer token)
router.get(
  "/dashboard",
  function (req, res) {
    return res.json({
      Message: "Admin Dashboard",
    });
  }
);

// GET /organizer/admin
// API Name : Admin Check (moved from auth.js)
// Purpose  : Placeholder that returns a static message.
// Role     : Organizer / Admin (Bearer token)
router.get(
  "/admin",
  function (req, res) {
    return res.json({
      Message: "Admin",
    });
  }
);

// Block or unblock users.

async function setBlocked(req, res, block) {

  try {

    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({
        Message: "Invalid id",
      });
    }

    if (req.params.id === req.user.id) {
      return res.status(400).json({
        Message: "You cannot block yourself",
      });
    }

    var from = block ? "active" : "blocked";
    var to = block ? "blocked" : "active";

    var filter = {
      _id: new ObjectId(req.params.id),
      status: from,
    };

    if (block) {
      filter.role = { $ne: "Admin" };
    }

    var result = await users.findOneAndUpdate(
      filter,
      {
        $set: {
          status: to,
          statusChangedAt: new Date(),
        },
      },
      {
        returnDocument: "after",
        projection: { email: 1 },
      }
    );

    var user =
      result && result.value !== undefined
        ? result.value
        : result;

    if (!user) {
      return res.status(404).json({
        Message: "User not found or status cannot be changed",
      });
    }

    if (block) {

      await refreshTokens.deleteMany({
        userId: user._id,
      });
    }

    return res.json({
      Message: block ? "User blocked" : "User unblocked",
      Status: to,
    });

  } catch (error) {
    return serverError(res, error);
  }
}

// PATCH /organizer/users/:id/block
// API Name : Block User (moved from auth.js)
// Purpose  : Blocks an active non-Admin user and deletes their refresh tokens.
// Role     : Organizer / Admin (Bearer token)
router.patch(
  "/users/:id/block",
  function (req, res) {
    return setBlocked(req, res, true);
  }
);

// PATCH /organizer/users/:id/unblock
// API Name : Unblock User (moved from auth.js)
// Purpose  : Sets a blocked user back to active.
// Role     : Organizer / Admin (Bearer token)
router.patch(
  "/users/:id/unblock",
  function (req, res) {
    return setBlocked(req, res, false);
  }
);

// Admin: delete user.

// DELETE /organizer/delete/:id
// API Name : Delete User (moved from auth.js)
// Purpose  : Deletes a user and their refresh tokens, OTPs and Exhibitor requests.
// Role     : Organizer / Admin (Bearer token)
router.delete(
  "/delete/:id",
  async function (req, res) {

    try {

      if (!ObjectId.isValid(req.params.id)) {
        return res.status(400).json({
          Message: "Invalid id",
        });
      }

      if (req.params.id === req.user.id) {
        return res.status(400).json({
          Message: "You cannot delete yourself",
        });
      }

      var result = await users.findOneAndDelete(
        {
          _id: new ObjectId(req.params.id),
        },
        {
          projection: {
            email: 1,
            role: 1,
          },
        }
      );

      var deleted =
        result && result.value !== undefined
          ? result.value
          : result;

      if (!deleted) {
        return res.status(404).json({
          Message: "No User Found",
        });
      }

      await refreshTokens.deleteMany({
        userId: deleted._id,
      });

      await otps.deleteMany({
        email: deleted.email,
      });

      await exhibitorReqs.deleteMany({
        userId: deleted._id,
      });

      return res.json({
        Message: "Deleted",
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);


module.exports = router;

//Organizer ki purani apis

// var express = require("express");
// var rateLimit = require("express-rate-limit");
// var { z } = require("zod");
// var { MongoClient, ObjectId } = require("mongodb");
// var { auth } = require("../Authentication & Authorization/auth");
// var path = require("path");
// var sendemail = require("../Services/emailservice");
// require("dotenv").config();

// var router = express.Router();

// /* ================= CONFIG ================= */
// var EXPO_STATUSES = ["draft", "published", "completed", "cancelled"];
// var BOOTH_SIZES = ["small", "medium", "large"];
// var MAX_BOOTHS_PER_EXPO = 500;
// var DEFAULT_FLOOR_PLAN = { width: 100, height: 100 };   // grid units (not pixels)
// var OID_RE = /^[0-9a-fA-F]{24}$/;
// var ISO_DT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/;

// /* ================= DB ================= */
// var mongoserver = new MongoClient(process.env.MONGO_URL, { maxPoolSize: 20 });
// var db = mongoserver.db(process.env.DATABASE_NAME || "EventSphereManagement");
// var users = db.collection("users");
// var exhibitorReqs = db.collection("exhibitor_requests");
// var expos = db.collection("expos");
// var booths = db.collection("booths");
// var sessions = db.collection("expo_sessions");
// var registrations = db.collection("registrations");
// var bookmarks = db.collection("bookmarks");
// var boothVisits = db.collection("booth_visits");
// var messages = db.collection("messages");
// var feedback = db.collection("feedback");
// var supportRequests = db.collection("support_requests");
// var expoApps = db.collection("expo_applications");

// var ready = (async function () {
//   await mongoserver.connect();
//   await expos.createIndex({ status: 1, startDate: -1 });
//   await booths.createIndex({ expoId: 1, boothNumber: 1 }, { unique: true });   // no duplicate booth number in one expo
//   await booths.createIndex({ exhibitorId: 1 });
//   await sessions.createIndex({ expoId: 1, startTime: 1 });
//   await sessions.createIndex({ expoId: 1, locationKey: 1, startTime: 1 });
//   await exhibitorReqs.createIndex({ status: 1, createdAt: -1 });
//   await messages.createIndex({ toUserId: 1, createdAt: -1 });
//   await feedback.createIndex({ createdAt: -1 });
//   await supportRequests.createIndex({ status: 1, createdAt: -1 });
//   await expoApps.createIndex({ expoId: 1, status: 1, createdAt: -1 });
// })();
// ready.catch(function (e) {
//   console.error("Organizer DB init failed:", e);
//   process.exit(1);
// });
// router.use(async function (req, res, next) {
//   try { await ready; next(); } catch (e) { res.status(503).json({ Message: "Service unavailable" }); }
// });

// /* ================= SECURITY FOR THE WHOLE ROUTER ================= */
// router.use(rateLimit({
//   windowMs: 15 * 60 * 1000,
//   max: 600,
//   standardHeaders: true,
//   legacyHeaders: false,
//   message: { Message: "Too many requests, please try again later" },
// }));
// router.use(auth("Admin"));                      // every route below is Admin only

// // Ids in the URL must look like a MongoDB ObjectId, otherwise 400 (stops bad input early)
// ["id", "boothId", "sessionId", "exhibitorId", "requestId", "messageId", "supportId", "applicationId", "docId"].forEach(function (name) {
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


// // copy of an object without undefined values (so a PATCH never writes "undefined")
// function defined(obj) {
//   var out = {};
//   Object.keys(obj).forEach(function (k) { if (obj[k] !== undefined) out[k] = obj[k]; });
//   return out;
// }

// function rectsOverlap(a, b) {
//   return a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y;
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

// // short text: no < or > characters (extra protection against stored script injection)
// var shortText = function (min, max) {
//   return z.string().trim().min(min).max(max).refine(function (v) { return !/[<>]/.test(v); }, "Characters < and > are not allowed");
// };
// var longText = function (max) { return z.string().trim().max(max); };

// // date-time must include a timezone, e.g. 2027-03-15T09:00:00Z
// var isoDateTime = z.string()
//   .regex(ISO_DT_RE, "Use ISO date-time with timezone, e.g. 2027-03-15T09:00:00Z")
//   .refine(function (v) { return !isNaN(Date.parse(v)); }, "Invalid date")
//   .transform(function (v) { return new Date(v); });

// var floorPlanSchema = z.object({
//   width: z.number().int().min(10).max(1000),
//   height: z.number().int().min(10).max(1000),
// }).strict();

// var expoBase = z.object({
//   title: shortText(3, 120),
//   description: longText(2000),
//   theme: shortText(2, 100),
//   location: shortText(2, 200),
//   startDate: isoDateTime,
//   endDate: isoDateTime,
//   floorPlan: floorPlanSchema,
// });
// var datesOk = function (d) { return !d.startDate || !d.endDate || d.endDate > d.startDate; };
// var datesMsg = { message: "endDate must be after startDate", path: ["endDate"] };

// var createExpoSchema = expoBase
//   .partial({ description: true, theme: true, floorPlan: true })      // everything else is required
//   .strict()
//   .refine(datesOk, datesMsg);

// var updateExpoSchema = expoBase
//   .extend({ status: z.enum(EXPO_STATUSES) })
//   .partial()
//   .strict()
//   .refine(nonEmpty, { message: "Nothing to update" })
//   .refine(datesOk, datesMsg);

// var boothBase = z.object({
//   boothNumber: z.string().trim().min(1).max(20).regex(/^[A-Za-z0-9-]+$/, "Booth number: letters, numbers and - only"),
//   size: z.enum(BOOTH_SIZES),
//   price: z.number().min(0).max(10000000),
//   notes: longText(500),
//   x: z.number().int().min(0).max(1000),
//   y: z.number().int().min(0).max(1000),
//   width: z.number().int().min(1).max(1000),
//   height: z.number().int().min(1).max(1000),
// });
// var createBoothSchema = boothBase
//   .partial({ price: true, notes: true })                              // everything else is required
//   .strict();
// var updateBoothSchema = boothBase.partial().strict().refine(nonEmpty, { message: "Nothing to update" });

// var assignSchema = z.object({
//   exhibitorId: z.string().regex(OID_RE, "Invalid exhibitorId"),
// }).strict();

// var speakerSchema = z.object({
//   name: shortText(2, 100),
//   bio: longText(500).optional(),
//   company: shortText(2, 100).optional(),
// }).strict();

// var sessionBase = z.object({
//   title: shortText(3, 150),
//   description: longText(2000),
//   topic: shortText(2, 100),
//   speaker: speakerSchema,
//   location: shortText(1, 100),                                   // room / hall name
//   startTime: isoDateTime,
//   endTime: isoDateTime,
//   capacity: z.number().int().min(1).max(100000).nullable(),      // null = no limit
// });
// var timesOk = function (d) { return !d.startTime || !d.endTime || d.endTime > d.startTime; };
// var timesMsg = { message: "endTime must be after startTime", path: ["endTime"] };

// var createSessionSchema = sessionBase
//   .partial({ description: true, capacity: true })                     // everything else is required
//   .strict()
//   .refine(timesOk, timesMsg);
// var updateSessionSchema = sessionBase
//   .partial()
//   .strict()
//   .refine(nonEmpty, { message: "Nothing to update" })
//   .refine(timesOk, timesMsg);

// var listQuerySchema = z.object({
//   page: z.coerce.number().int().min(1).max(100000).default(1),
//   limit: z.coerce.number().int().min(1).max(50).default(20),
//   status: z.enum(EXPO_STATUSES).optional(),
// });

// /* ================= LOADERS ================= */
// // loads the expo from :id and puts it in req.expo (404 if missing)
// async function withExpo(req, res, next) {
//   try {
//     var expo = await expos.findOne({ _id: new ObjectId(req.params.id) });
//     if (!expo) return res.status(404).json({ Message: "Expo not found" });
//     req.expo = expo;
//     next();
//   } catch (error) {
//     return serverError(res, error);
//   }
// }

// // company name of an exhibitor: latest approved request, else the name given at registration
// async function companyOf(user) {
//   var r = await exhibitorReqs.findOne(
//     { userId: user._id, status: "approved" },
//     { sort: { createdAt: -1 }, projection: { companyName: 1 } }
//   );
//   return (r && r.companyName) || user.companyName || null;
// }

// /* ================= DASHBOARD SUMMARY ================= */
// router.get("/dashboard/summary", async function (req, res) {
//   try {
//     var now = new Date();
//     var results = await Promise.all([
//       expos.aggregate([{ $group: { _id: "$status", count: { $sum: 1 } } }]).toArray(),
//       exhibitorReqs.countDocuments({ status: "pending" }),
//       users.countDocuments({ role: "Exhibitor", status: "active" }),
//       booths.countDocuments({}),
//       booths.countDocuments({ exhibitorId: { $ne: null } }),
//       sessions.countDocuments({ startTime: { $gte: now } }),
//     ]);
//     var byStatus = {};
//     EXPO_STATUSES.forEach(function (s) { byStatus[s] = 0; });
//     results[0].forEach(function (r) { byStatus[r._id] = r.count; });
//     return res.json({
//       Expos: byStatus,
//       PendingExhibitorRequests: results[1],
//       ActiveExhibitors: results[2],
//       Booths: { total: results[3], assigned: results[4], available: results[3] - results[4] },
//       UpcomingSessions: results[5],
//       GeneratedAt: now,
//     });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= EXPO MANAGEMENT ================= */

// // ---------- Create expo ----------
// router.post("/expos", validate(createExpoSchema), async function (req, res) {
//   try {
//     var input = req.body;
//     var now = new Date();
//     var doc = {
//       title: input.title,
//       description: input.description || "",
//       theme: input.theme || "",
//       location: input.location,
//       startDate: input.startDate,
//       endDate: input.endDate,
//       floorPlan: input.floorPlan || DEFAULT_FLOOR_PLAN,
//       status: "draft",                                   // organizer publishes it later with PATCH
//       createdBy: new ObjectId(req.user.id),
//       createdAt: now,
//       updatedAt: now,
//     };
//     var r = await expos.insertOne(doc);
//     doc._id = r.insertedId;
//     return res.status(201).json({ Message: "Expo created", Expo: doc });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- List expos (?page=1&limit=20&status=published) ----------
// router.get("/expos", async function (req, res) {
//   try {
//     var q = listQuerySchema.safeParse(req.query);
//     if (!q.success) return res.status(400).json({ Message: "Invalid query", Errors: q.error.issues.map(function (i) { return i.message; }) });
//     var filter = q.data.status ? { status: q.data.status } : {};
//     var total = await expos.countDocuments(filter);
//     var list = await expos.find(filter)
//       .sort({ startDate: -1 })
//       .skip((q.data.page - 1) * q.data.limit)
//       .limit(q.data.limit)
//       .toArray();
//     return res.json({ Page: q.data.page, Limit: q.data.limit, Total: total, Expos: list });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- One expo (with counts) ----------
// router.get("/expos/:id", withExpo, async function (req, res) {
//   try {
//     var counts = await Promise.all([
//       booths.countDocuments({ expoId: req.expo._id }),
//       booths.countDocuments({ expoId: req.expo._id, exhibitorId: { $ne: null } }),
//       sessions.countDocuments({ expoId: req.expo._id }),
//     ]);
//     return res.json({ Expo: req.expo, Booths: counts[0], BoothsAssigned: counts[1], Sessions: counts[2] });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Edit expo (send only the fields that change) ----------
// router.patch("/expos/:id", validate(updateExpoSchema), withExpo, async function (req, res) {
//   try {
//     var cur = req.expo;
//     var d = defined(req.body);
//     var start = d.startDate || cur.startDate;
//     var end = d.endDate || cur.endDate;
//     if (end <= start) return res.status(400).json({ Message: "endDate must be after startDate" });

//     // dates must still contain every existing session
//     if (d.startDate || d.endDate) {
//       var outside = await sessions.countDocuments({
//         expoId: cur._id,
//         $or: [{ startTime: { $lt: start } }, { endTime: { $gt: end } }],
//       });
//       if (outside > 0) return res.status(409).json({ Message: outside + " session(s) fall outside the new dates. Move them first." });
//     }
//     // floor plan must still contain every existing booth
//     if (d.floorPlan) {
//       var tooBig = await booths.countDocuments({
//         expoId: cur._id,
//         $or: [
//           { $expr: { $gt: [{ $add: ["$x", "$width"] }, d.floorPlan.width] } },
//           { $expr: { $gt: [{ $add: ["$y", "$height"] }, d.floorPlan.height] } },
//         ],
//       });
//       if (tooBig > 0) return res.status(409).json({ Message: tooBig + " booth(s) do not fit in the new floor plan." });
//     }

//     var set = Object.assign({}, d, { updatedAt: new Date(), updatedBy: new ObjectId(req.user.id) });
//     var updated = unwrap(await expos.findOneAndUpdate({ _id: cur._id }, { $set: set }, { returnDocument: "after" }));
//     return res.json({ Message: "Expo updated", Expo: updated });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Delete expo (archive if it has data, otherwise delete) ----------
// router.delete("/expos/:id", withExpo, async function (req, res) {
//   try {
//     var expoId = req.expo._id;

//     // Check if real users have already used this expo (registrations, bookmarks, visits, booths, applications)
//     var counts = await Promise.all([
//       registrations.countDocuments({ expoId: expoId }),
//       bookmarks.countDocuments({ expoId: expoId }),
//       boothVisits.countDocuments({ expoId: expoId }),
//       booths.countDocuments({ expoId: expoId, exhibitorId: { $ne: null } }),
//       expoApps.countDocuments({ expoId: expoId }),
//     ]);
//     var deps = {
//       registrations: counts[0],
//       bookmarks: counts[1],
//       boothVisits: counts[2],
//       assignedBooths: counts[3],
//       applications: counts[4],
//     };
//     var hasData = counts.some(function (n) { return n > 0; });

//     // CASE 1: it has data -> archive only (nothing is deleted)
//     if (hasData) {
//       if (req.expo.status === "cancelled") {
//         return res.status(409).json({ Message: "Expo is already archived" });
//       }
//       var now = new Date();
//       await expos.updateOne(
//         { _id: expoId },
//         { $set: { status: "cancelled", archivedAt: now, archivedBy: new ObjectId(req.user.id), updatedAt: now } }
//       );

//       return res.json({
//         Message: "Expo has existing data, so it was archived (status: cancelled) and not deleted",
//         Action: "archived",
//         Dependencies: deps,
//       });
//     }

//     // CASE 2: no data -> safe to delete for good (its own booths and sessions go with it)
//     var del = await expos.deleteOne({ _id: expoId });
//     if (del.deletedCount !== 1) return res.status(404).json({ Message: "Expo not found" });

//     var removed = await Promise.all([
//       booths.deleteMany({ expoId: expoId }),
//       sessions.deleteMany({ expoId: expoId }),
//     ]);
    
//     return res.json({ Message: "Expo deleted", Action: "deleted" });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= BOOTHS (floor plan) ================= */

// // returns null if the booth fits, otherwise { code, msg }
// async function checkBoothPlacement(expo, b, excludeId) {
//   if (b.x + b.width > expo.floorPlan.width || b.y + b.height > expo.floorPlan.height) {
//     return { code: 400, msg: "Booth is outside the floor plan (" + expo.floorPlan.width + " x " + expo.floorPlan.height + ")" };
//   }
//   var q = { expoId: expo._id };
//   if (excludeId) q._id = { $ne: excludeId };
//   var others = await booths.find(q).project({ x: 1, y: 1, width: 1, height: 1, boothNumber: 1 }).limit(MAX_BOOTHS_PER_EXPO).toArray();
//   for (var i = 0; i < others.length; i++) {
//     if (rectsOverlap(b, others[i])) return { code: 409, msg: "Booth overlaps with booth " + others[i].boothNumber };
//   }
//   return null;
// }

// var boothView = function (b) {
//   return Object.assign({}, b, { status: b.exhibitorId ? "assigned" : "available" });
// };

// // ---------- Create booth on the floor plan ----------
// router.post("/expos/:id/booths", validate(createBoothSchema), withExpo, async function (req, res) {
//   try {
//     var input = req.body;
//     var count = await booths.countDocuments({ expoId: req.expo._id });
//     if (count >= MAX_BOOTHS_PER_EXPO) return res.status(409).json({ Message: "Booth limit reached for this expo" });

//     var problem = await checkBoothPlacement(req.expo, input, null);
//     if (problem) return res.status(problem.code).json({ Message: problem.msg });

//     var now = new Date();
//     var doc = {
//       expoId: req.expo._id,
//       boothNumber: input.boothNumber.toUpperCase(),
//       size: input.size,
//       price: input.price === undefined ? 0 : input.price,
//       notes: input.notes || "",
//       x: input.x, y: input.y, width: input.width, height: input.height,
//       exhibitorId: null,                                 // null = available
//       companyName: null,
//       createdAt: now,
//       updatedAt: now,
//     };
//     var r = await booths.insertOne(doc);
//     doc._id = r.insertedId;
    
//     return res.status(201).json({ Message: "Booth created", Booth: boothView(doc) });
//   } catch (error) {
//     if (error && error.code === 11000) return res.status(409).json({ Message: "Booth number already exists in this expo" });
//     return serverError(res, error);
//   }
// });

// // ---------- List booths of an expo (the floor plan) ----------
// router.get("/expos/:id/booths", withExpo, async function (req, res) {
//   try {
//     var list = await booths.find({ expoId: req.expo._id }).sort({ boothNumber: 1 }).limit(MAX_BOOTHS_PER_EXPO).toArray();
//     return res.json({ FloorPlan: req.expo.floorPlan, Booths: list.map(boothView) });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Edit booth details / position ----------
// router.patch("/expos/:id/booths/:boothId", validate(updateBoothSchema), withExpo, async function (req, res) {
//   try {
//     var d = defined(req.body);
//     var boothId = new ObjectId(req.params.boothId);
//     var cur = await booths.findOne({ _id: boothId, expoId: req.expo._id });
//     if (!cur) return res.status(404).json({ Message: "Booth not found" });

//     if (d.boothNumber) d.boothNumber = d.boothNumber.toUpperCase();
//     var next = {
//       x: d.x !== undefined ? d.x : cur.x,
//       y: d.y !== undefined ? d.y : cur.y,
//       width: d.width !== undefined ? d.width : cur.width,
//       height: d.height !== undefined ? d.height : cur.height,
//     };
//     if (["x", "y", "width", "height"].some(function (k) { return d[k] !== undefined; })) {
//       var problem = await checkBoothPlacement(req.expo, next, boothId);
//       if (problem) return res.status(problem.code).json({ Message: problem.msg });
//     }

//     var set = Object.assign({}, d, { updatedAt: new Date() });
//     var updated = unwrap(await booths.findOneAndUpdate({ _id: boothId, expoId: req.expo._id }, { $set: set }, { returnDocument: "after" }));
//     return res.json({ Message: "Booth updated", Booth: boothView(updated) });
//   } catch (error) {
//     if (error && error.code === 11000) return res.status(409).json({ Message: "Booth number already exists in this expo" });
//     return serverError(res, error);
//   }
// });

// // ---------- Delete booth (must be unassigned) ----------
// router.delete("/expos/:id/booths/:boothId", withExpo, async function (req, res) {
//   try {
//     var boothId = new ObjectId(req.params.boothId);
//     var del = await booths.findOneAndDelete({ _id: boothId, expoId: req.expo._id, exhibitorId: null });
//     var gone = unwrap(del);
//     if (!gone) {
//       var exists = await booths.findOne({ _id: boothId, expoId: req.expo._id }, { projection: { _id: 1 } });
//       if (exists) return res.status(409).json({ Message: "Booth is assigned to an exhibitor. Unassign it first." });
//       return res.status(404).json({ Message: "Booth not found" });
//     }
//     await boothVisits.deleteMany({ boothId: boothId });
    
//     return res.json({ Message: "Booth deleted" });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= EXHIBITORS + BOOTH ALLOCATION ================= */

// // ---------- Approved (active) exhibitors, to pick from when assigning a booth ----------
// router.get("/exhibitors", async function (req, res) {
//   try {
//     var list = await users.aggregate([
//       { $match: { role: "Exhibitor", status: "active" } },
//       { $sort: { name: 1 } },
//       { $limit: 200 },
//       {
//         $lookup: {
//           from: "exhibitor_requests",
//           let: { uid: "$_id" },
//           pipeline: [
//             { $match: { $expr: { $and: [{ $eq: ["$userId", "$$uid"] }, { $eq: ["$status", "approved"] }] } } },
//             { $sort: { createdAt: -1 } },
//             { $limit: 1 },
//             { $project: { _id: 0, companyName: 1 } },
//           ],
//           as: "approved",
//         },
//       },
//       {
//         $project: {
//           name: 1,
//           email: 1,
//           companyName: { $ifNull: [{ $arrayElemAt: ["$approved.companyName", 0] }, "$companyName"] },
//         },
//       },
//     ]).toArray();
//     return res.json({ Exhibitors: list });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Assign a booth to an exhibitor ----------
// router.put("/expos/:id/booths/:boothId/assign", validate(assignSchema), withExpo, async function (req, res) {
//   try {
//     var boothId = new ObjectId(req.params.boothId);
//     var exhibitor = await users.findOne(
//       { _id: new ObjectId(req.body.exhibitorId), role: "Exhibitor", status: "active" },
//       { projection: { name: 1, email: 1, companyName: 1 } }
//     );
//     if (!exhibitor) return res.status(400).json({ Message: "Exhibitor not found or not active" });

//     var company = await companyOf(exhibitor);
//     // only succeeds if the booth is still free (safe even if two admins click at the same time)
//     var b = unwrap(await booths.findOneAndUpdate(
//       { _id: boothId, expoId: req.expo._id, exhibitorId: null },
//       { $set: { exhibitorId: exhibitor._id, companyName: company, assignedAt: new Date(), updatedAt: new Date() } },
//       { returnDocument: "after" }
//     ));
//     if (!b) {
//       var exists = await booths.findOne({ _id: boothId, expoId: req.expo._id }, { projection: { _id: 1 } });
//       if (exists) return res.status(409).json({ Message: "Booth is already assigned" });
//       return res.status(404).json({ Message: "Booth not found" });
//     }
    
//     return res.json({ Message: "Booth assigned", Booth: boothView(b) });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Remove the exhibitor from a booth ----------
// router.delete("/expos/:id/booths/:boothId/assign", withExpo, async function (req, res) {
//   try {
//     var boothId = new ObjectId(req.params.boothId);
//     var before = unwrap(await booths.findOneAndUpdate(
//       { _id: boothId, expoId: req.expo._id, exhibitorId: { $ne: null } },
//       { $set: { exhibitorId: null, companyName: null, updatedAt: new Date() }, $unset: { assignedAt: "" } },
//       { returnDocument: "before" }
//     ));
//     if (!before) {
//       var exists = await booths.findOne({ _id: boothId, expoId: req.expo._id }, { projection: { _id: 1 } });
//       if (exists) return res.status(409).json({ Message: "Booth is not assigned" });
//       return res.status(404).json({ Message: "Booth not found" });
//     }
    
//     return res.json({ Message: "Booth is free again" });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= SCHEDULE (sessions) ================= */

// // returns null if OK, otherwise { code, msg }
// async function checkSessionRules(expo, s, excludeId) {
//   if (s.startTime < expo.startDate || s.endTime > expo.endDate) {
//     return { code: 400, msg: "Session must be inside the expo dates" };
//   }
//   var q = {
//     expoId: expo._id,
//     startTime: { $lt: s.endTime },
//     endTime: { $gt: s.startTime },
//     $or: [{ locationKey: s.location.toLowerCase() }, { speakerKey: s.speaker.name.toLowerCase() }],
//   };
//   if (excludeId) q._id = { $ne: excludeId };
//   var clash = await sessions.findOne(q, { projection: { title: 1, locationKey: 1 } });
//   if (clash) {
//     var sameRoom = clash.locationKey === s.location.toLowerCase();
//     return { code: 409, msg: (sameRoom ? "This location is already booked" : "This speaker is already booked") + " at that time by \"" + clash.title + "\"" };
//   }
//   return null;
// }

// // ---------- Create session ----------
// router.post("/expos/:id/sessions", validate(createSessionSchema), withExpo, async function (req, res) {
//   try {
//     var input = req.body;
//     var problem = await checkSessionRules(req.expo, input, null);
//     if (problem) return res.status(problem.code).json({ Message: problem.msg });

//     var now = new Date();
//     var doc = {
//       expoId: req.expo._id,
//       title: input.title,
//       description: input.description || "",
//       topic: input.topic,
//       speaker: input.speaker,
//       location: input.location,
//       locationKey: input.location.toLowerCase(),
//       speakerKey: input.speaker.name.toLowerCase(),
//       startTime: input.startTime,
//       endTime: input.endTime,
//       capacity: input.capacity === undefined ? null : input.capacity,
//       createdAt: now,
//       updatedAt: now,
//     };
//     var r = await sessions.insertOne(doc);
//     doc._id = r.insertedId;
//     return res.status(201).json({ Message: "Session created", Session: doc });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- List sessions of an expo (schedule, in time order) ----------
// router.get("/expos/:id/sessions", withExpo, async function (req, res) {
//   try {
//     var list = await sessions.find({ expoId: req.expo._id }).sort({ startTime: 1 }).limit(1000).toArray();
//     return res.json({ Sessions: list });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- One session ----------
// router.get("/expos/:id/sessions/:sessionId", withExpo, async function (req, res) {
//   try {
//     var s = await sessions.findOne({ _id: new ObjectId(req.params.sessionId), expoId: req.expo._id });
//     if (!s) return res.status(404).json({ Message: "Session not found" });
//     return res.json({ Session: s });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Edit session (time, room, speaker, topic ...) ----------
// router.patch("/expos/:id/sessions/:sessionId", validate(updateSessionSchema), withExpo, async function (req, res) {
//   try {
//     var d = defined(req.body);
//     var sessionId = new ObjectId(req.params.sessionId);
//     var cur = await sessions.findOne({ _id: sessionId, expoId: req.expo._id });
//     if (!cur) return res.status(404).json({ Message: "Session not found" });

//     var next = {
//       startTime: d.startTime || cur.startTime,
//       endTime: d.endTime || cur.endTime,
//       location: d.location || cur.location,
//       speaker: d.speaker || cur.speaker,
//     };
//     if (next.endTime <= next.startTime) return res.status(400).json({ Message: "endTime must be after startTime" });
//     var problem = await checkSessionRules(req.expo, next, sessionId);
//     if (problem) return res.status(problem.code).json({ Message: problem.msg });

//     if (d.capacity) {
//       var regs = await registrations.countDocuments({ sessionId: sessionId });
//       if (regs > d.capacity) return res.status(409).json({ Message: regs + " people are already registered. Capacity cannot be lower." });
//     }

//     var set = Object.assign({}, d, { updatedAt: new Date() });
//     if (d.location) set.locationKey = d.location.toLowerCase();
//     if (d.speaker) set.speakerKey = d.speaker.name.toLowerCase();
//     var updated = unwrap(await sessions.findOneAndUpdate({ _id: sessionId, expoId: req.expo._id }, { $set: set }, { returnDocument: "after" }));
   
//     return res.json({ Message: "Session updated", Session: updated });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Delete session ----------
// router.delete("/expos/:id/sessions/:sessionId", withExpo, async function (req, res) {
//   try {
//     var sessionId = new ObjectId(req.params.sessionId);
//     var gone = unwrap(await sessions.findOneAndDelete({ _id: sessionId, expoId: req.expo._id }));
//     if (!gone) return res.status(404).json({ Message: "Session not found" });
//     await Promise.all([registrations.deleteMany({ sessionId: sessionId }), bookmarks.deleteMany({ sessionId: sessionId })]);
//     return res.json({ Message: "Session deleted" });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= ANALYTICS ================= */
// // Poll this endpoint every few seconds from the dashboard for "real-time" numbers.
// router.get("/expos/:id/analytics", withExpo, async function (req, res) {
//   try {
//     var expoId = req.expo._id;
//     var perSession = function (col) {
//       return col.aggregate([
//         { $match: { expoId: expoId, sessionId: { $ne: null } } },
//         { $group: { _id: "$sessionId", count: { $sum: 1 } } },
//       ]).toArray();
//     };
//     var r = await Promise.all([
//       booths.countDocuments({ expoId: expoId }),
//       booths.countDocuments({ expoId: expoId, exhibitorId: { $ne: null } }),
//       sessions.find({ expoId: expoId }).project({ title: 1, capacity: 1 }).limit(1000).toArray(),
//       perSession(registrations),
//       perSession(bookmarks),
//       registrations.countDocuments({ expoId: expoId, sessionId: null }),
//       registrations.aggregate([{ $match: { expoId: expoId } }, { $group: { _id: "$userId" } }, { $count: "n" }]).toArray(),
//       bookmarks.countDocuments({ expoId: expoId }),
//       boothVisits.countDocuments({ expoId: expoId }),
//       boothVisits.aggregate([
//         { $match: { expoId: expoId } },
//         { $group: { _id: "$boothId", visits: { $sum: 1 } } },
//         { $sort: { visits: -1 } },
//         { $limit: 10 },
//       ]).toArray(),
//     ]);

//     var regMap = {}, bmMap = {}, sessionRegTotal = 0;
//     r[3].forEach(function (x) { regMap[String(x._id)] = x.count; sessionRegTotal += x.count; });
//     r[4].forEach(function (x) { bmMap[String(x._id)] = x.count; });

//     var popularity = r[2].map(function (s) {
//       var reg = regMap[String(s._id)] || 0;
//       return {
//         sessionId: s._id,
//         title: s.title,
//         registrations: reg,
//         bookmarks: bmMap[String(s._id)] || 0,
//         capacity: s.capacity || null,
//         fillRatePercent: s.capacity ? Math.round((reg / s.capacity) * 100) : null,
//       };
//     }).sort(function (a, b) { return b.registrations - a.registrations || b.bookmarks - a.bookmarks; }).slice(0, 10);

//     var topBoothIds = r[9].map(function (x) { return x._id; });
//     var topBooths = topBoothIds.length
//       ? await booths.find({ _id: { $in: topBoothIds } }).project({ boothNumber: 1, companyName: 1 }).toArray()
//       : [];
//     var boothInfo = {};
//     topBooths.forEach(function (b) { boothInfo[String(b._id)] = b; });
//     var boothTraffic = r[9].map(function (x) {
//       var b = boothInfo[String(x._id)] || {};
//       return { boothId: x._id, boothNumber: b.boothNumber || null, companyName: b.companyName || null, visits: x.visits };
//     });

//     var uniqueAttendees = r[6].length ? r[6][0].n : 0;
//     return res.json({
//       Expo: { id: expoId, title: req.expo.title, status: req.expo.status },
//       Booths: { total: r[0], assigned: r[1], available: r[0] - r[1] },
//       Engagement: {
//         uniqueAttendees: uniqueAttendees,
//         expoRegistrations: r[5],
//         sessionRegistrations: sessionRegTotal,
//         bookmarks: r[7],
//         boothVisits: r[8],
//         avgSessionRegistrationsPerAttendee: uniqueAttendees ? Math.round((sessionRegTotal / uniqueAttendees) * 100) / 100 : 0,
//       },
//       SessionPopularity: popularity,
//       BoothTraffic: boothTraffic,
//       GeneratedAt: new Date(),
//     });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= EXTRA CONFIG + VALIDATION ================= */
// var APPLICATION_STATUSES = ["pending", "approved", "rejected"];
// var SUPPORT_STATUSES = ["open", "in_progress", "resolved"];

// // page and limit are shared by all list routes
// var pageFields = {
//   page: z.coerce.number().int().min(1).max(100000).default(1),
//   limit: z.coerce.number().int().min(1).max(50).default(20),
// };
// var applicationQuerySchema = z.object(Object.assign({}, pageFields, { status: z.enum(APPLICATION_STATUSES).optional() }));
// var reportQuerySchema = z.object(Object.assign({}, pageFields, { status: z.enum(EXPO_STATUSES).optional() }));
// var inboxQuerySchema = z.object(Object.assign({}, pageFields, { unread: z.enum(["true", "false"]).optional() }));
// var feedbackQuerySchema = z.object(Object.assign({}, pageFields, { role: z.enum(["Attendee", "Exhibitor"]).optional() }));
// var supportQuerySchema = z.object(Object.assign({}, pageFields, { status: z.enum(SUPPORT_STATUSES).optional() }));
// var supportStatusSchema = z.object({ status: z.enum(SUPPORT_STATUSES) }).strict();

// // Validates req.query. On error it sends 400 and returns null.
// function parseQuery(schema, req, res) {
//   var q = schema.safeParse(req.query);
//   if (!q.success) {
//     res.status(400).json({ Message: "Invalid query", Errors: q.error.issues.map(function (i) { return i.message; }) });
//     return null;
//   }
//   return q.data;
// }

// // If the email fails, the API should not fail
// var safeEmail = function (to, subject, body) {
//   try { Promise.resolve(sendemail(to, subject, body)).catch(function () { }); } catch (e) { }
// };

// /* ================= EXHIBITOR APPLICATIONS (tracker 23, 24, 25) ================= */

// // ---------- List applications (?status=pending&page=1&limit=20) ----------
// router.get("/exhibitor-applications", async function (req, res) {
//   try {
//     var q = parseQuery(applicationQuerySchema, req, res);
//     if (!q) return;
//     var match = q.status ? { status: q.status } : {};
//     var total = await exhibitorReqs.countDocuments(match);
//     var list = await exhibitorReqs.aggregate([
//       { $match: match },
//       { $sort: { createdAt: -1 } },
//       { $skip: (q.page - 1) * q.limit },
//       { $limit: q.limit },
//       { $lookup: { from: "users", localField: "userId", foreignField: "_id", as: "user" } },
//       { $unwind: { path: "$user", preserveNullAndEmptyArrays: true } },
//       {
//         $project: {                                       // password is never returned
//           companyName: 1, status: 1, createdAt: 1, reviewedAt: 1, userId: 1,
//           name: "$user.name", email: "$user.email",
//         },
//       },
//     ]).toArray();
//     return res.json({ Page: q.page, Limit: q.limit, Total: total, Applications: list });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Approve or reject (shared code) ----------
// async function reviewApplication(req, res, newStatus) {
//   try {
//     // only a pending request can be reviewed (safe if two admins click together)
//     var doc = unwrap(await exhibitorReqs.findOneAndUpdate(
//       { _id: new ObjectId(req.params.requestId), status: "pending" },
//       { $set: { status: newStatus, reviewedBy: new ObjectId(req.user.id), reviewedAt: new Date() } },
//       { returnDocument: "after" }
//     ));
//     if (!doc) return res.status(404).json({ Message: "Pending application not found" });

//     if (newStatus === "approved") {
//       await users.updateOne({ _id: doc.userId }, { $set: { role: "Exhibitor" } });
//     }
//     var u = await users.findOne({ _id: doc.userId }, { projection: { email: 1 } });
//     if (u) safeEmail(u.email, "Exhibitor Request " + newStatus, "Your exhibitor request has been " + newStatus + ".");

//     return res.json({ Message: "Application " + newStatus, Status: newStatus });
//   } catch (error) {
//     return serverError(res, error);
//   }
// }
// router.patch("/exhibitor-applications/:requestId/approve", function (req, res) { return reviewApplication(req, res, "approved"); });
// router.patch("/exhibitor-applications/:requestId/reject", function (req, res) { return reviewApplication(req, res, "rejected"); });

// /* ================= EXPO APPLICATIONS (exhibitors applying for an expo) ================= */
// // Folder where exhibitor.js saves the application documents (same folder, private)
// var EXHIBITOR_DOC_DIR = path.join(__dirname, "..", "uploads", "exhibitor-docs");

// var expoApplicationQuerySchema = z.object(Object.assign({}, pageFields, {
//   status: z.enum(APPLICATION_STATUSES).optional(),
//   expoId: z.string().regex(OID_RE, "Invalid expoId").optional(),
// }));

// // ---------- List expo applications (?expoId=...&status=pending&page=1&limit=20) ----------
// router.get("/expo-applications", async function (req, res) {
//   try {
//     var q = parseQuery(expoApplicationQuerySchema, req, res);
//     if (!q) return;
//     var match = {};
//     if (q.status) match.status = q.status;
//     if (q.expoId) match.expoId = new ObjectId(q.expoId);
//     var r = await Promise.all([
//       expoApps.countDocuments(match),
//       expoApps.aggregate([
//         { $match: match },
//         { $sort: { createdAt: -1 } },
//         { $skip: (q.page - 1) * q.limit },
//         { $limit: q.limit },
//         { $lookup: { from: "users", localField: "userId", foreignField: "_id", as: "user" } },
//         { $unwind: { path: "$user", preserveNullAndEmptyArrays: true } },
//         { $lookup: { from: "expos", localField: "expoId", foreignField: "_id", as: "expo" } },
//         { $unwind: { path: "$expo", preserveNullAndEmptyArrays: true } },
//         {
//           $project: {                                       // password and stored file names are never returned
//             companyName: 1, message: 1, status: 1, createdAt: 1, reviewedAt: 1, userId: 1, expoId: 1,
//             name: "$user.name", email: "$user.email", expoTitle: "$expo.title",
//             documents: {
//               $map: {
//                 input: { $ifNull: ["$documents", []] }, as: "d",
//                 in: { id: "$$d._id", originalName: "$$d.originalName", mime: "$$d.mime", size: "$$d.size", uploadedAt: "$$d.uploadedAt" },
//               },
//             },
//           },
//         },
//       ]).toArray(),
//     ]);
//     return res.json({ Page: q.page, Limit: q.limit, Total: r[0], Applications: r[1] });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Approve or reject an expo application (shared code) ----------
// async function reviewExpoApplication(req, res, newStatus) {
//   try {
//     // only a pending application can be reviewed (safe if two admins click together)
//     var doc = unwrap(await expoApps.findOneAndUpdate(
//       { _id: new ObjectId(req.params.applicationId), status: "pending" },
//       { $set: { status: newStatus, reviewedBy: new ObjectId(req.user.id), reviewedAt: new Date(), updatedAt: new Date() } },
//       { returnDocument: "after" }
//     ));
//     if (!doc) return res.status(404).json({ Message: "Pending application not found" });

//     var r = await Promise.all([
//       users.findOne({ _id: doc.userId }, { projection: { email: 1 } }),
//       expos.findOne({ _id: doc.expoId }, { projection: { title: 1 } }),
//     ]);
//     if (r[0]) {
//       safeEmail(r[0].email, "Expo Application " + newStatus,
//         "Your application for the expo \"" + (r[1] ? r[1].title : "") + "\" has been " + newStatus + ".");
//     }
    
//     return res.json({ Message: "Application " + newStatus, Status: newStatus });
//   } catch (error) {
//     return serverError(res, error);
//   }
// }
// router.patch("/expo-applications/:applicationId/approve", function (req, res) { return reviewExpoApplication(req, res, "approved"); });
// router.patch("/expo-applications/:applicationId/reject", function (req, res) { return reviewExpoApplication(req, res, "rejected"); });

// // ---------- Download one document of an application ----------
// router.get("/expo-applications/:applicationId/documents/:docId", async function (req, res) {
//   try {
//     var app = await expoApps.findOne({ _id: new ObjectId(req.params.applicationId) }, { projection: { documents: 1 } });
//     if (!app) return res.status(404).json({ Message: "Application not found" });
//     var d = (app.documents || []).find(function (x) { return String(x._id) === req.params.docId; });
//     if (!d) return res.status(404).json({ Message: "Document not found" });
//     var file = path.join(EXHIBITOR_DOC_DIR, path.basename(d.storedName));    // basename keeps the path inside the folder
//     res.setHeader("X-Content-Type-Options", "nosniff");
//     return res.download(file, d.originalName, function (err) {
//       if (err && !res.headersSent) res.status(404).json({ Message: "File not found" });
//     });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= EXHIBITOR DETAILS + REMOVE (tracker 22, 26) ================= */

// // ---------- One exhibitor: profile, application history, booths in all expos ----------
// router.get("/exhibitors/:exhibitorId", async function (req, res) {
//   try {
//     var uid = new ObjectId(req.params.exhibitorId);
//     var user = await users.findOne(
//       { _id: uid, role: "Exhibitor" },
//       { projection: { password: 0, failedAttempts: 0, lockUntil: 0 } }     // never return the password
//     );
//     if (!user) return res.status(404).json({ Message: "Exhibitor not found" });

//     var r = await Promise.all([
//       exhibitorReqs.find({ userId: uid }).sort({ createdAt: -1 }).limit(20).toArray(),
//       booths.aggregate([
//         { $match: { exhibitorId: uid } },
//         { $limit: 100 },
//         { $lookup: { from: "expos", localField: "expoId", foreignField: "_id", as: "expo" } },
//         { $unwind: { path: "$expo", preserveNullAndEmptyArrays: true } },
//         { $project: { boothNumber: 1, size: 1, expoId: 1, expoTitle: "$expo.title" } },
//       ]).toArray(),
//     ]);
//     return res.json({ Exhibitor: user, Applications: r[0], Booths: r[1] });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Remove an exhibitor from ONE expo ----------

// router.delete("/expos/:id/exhibitors/:exhibitorId", withExpo, async function (req, res) {
//   try {
//     var uid = new ObjectId(req.params.exhibitorId);
//     var mine = await booths.find({ expoId: req.expo._id, exhibitorId: uid }).project({ boothNumber: 1 }).limit(MAX_BOOTHS_PER_EXPO).toArray();
//     if (mine.length === 0) return res.status(404).json({ Message: "This exhibitor has no booth in this expo" });

//     await booths.updateMany(
//       { expoId: req.expo._id, exhibitorId: uid },
//       { $set: { exhibitorId: null, companyName: null, updatedAt: new Date() }, $unset: { assignedAt: "" } }
//     );
//     return res.json({ Message: "Exhibitor removed from this expo", BoothsFreed: mine.length });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= BOOTH DETAILS (tracker 29) ================= */
// router.get("/expos/:id/booths/:boothId", withExpo, async function (req, res) {
//   try {
//     var b = await booths.findOne({ _id: new ObjectId(req.params.boothId), expoId: req.expo._id });
//     if (!b) return res.status(404).json({ Message: "Booth not found" });

//     var exhibitor = null;
//     if (b.exhibitorId) {
//       exhibitor = await users.findOne({ _id: b.exhibitorId }, { projection: { name: 1, email: 1 } });
//     }
//     var visits = await boothVisits.countDocuments({ boothId: b._id });
//     return res.json({ Booth: boothView(b), Exhibitor: exhibitor, Visits: visits });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= REPORTS (tracker 41) ================= */
// // One row per expo. Counts are grouped in the database, so it stays fast.
// router.get("/reports", async function (req, res) {
//   try {
//     var q = parseQuery(reportQuerySchema, req, res);
//     if (!q) return;
//     var filter = q.status ? { status: q.status } : {};
//     var total = await expos.countDocuments(filter);
//     var list = await expos.find(filter)
//       .sort({ startDate: -1 })
//       .skip((q.page - 1) * q.limit)
//       .limit(q.limit)
//       .project({ title: 1, status: 1, startDate: 1, endDate: 1 })
//       .toArray();
//     var ids = list.map(function (e) { return e._id; });

//     // number of documents per expo, for one collection
//     var countBy = function (col, extra) {
//       return col.aggregate([
//         { $match: Object.assign({ expoId: { $in: ids } }, extra || {}) },
//         { $group: { _id: "$expoId", n: { $sum: 1 } } },
//       ]).toArray();
//     };
//     var r = await Promise.all([
//       countBy(booths),                                   // 0 total booths
//       countBy(booths, { exhibitorId: { $ne: null } }),   // 1 assigned booths
//       countBy(sessions),                                 // 2 sessions
//       countBy(registrations, { sessionId: null }),       // 3 expo registrations
//       countBy(registrations, { sessionId: { $ne: null } }), // 4 session registrations
//       countBy(bookmarks),                                // 5 bookmarks
//       countBy(boothVisits),                              // 6 booth visits
//     ]);
//     var maps = r.map(function (rows) {
//       var m = {};
//       rows.forEach(function (x) { m[String(x._id)] = x.n; });
//       return m;
//     });

//     var rows = list.map(function (e) {
//       var k = String(e._id);
//       var totalBooths = maps[0][k] || 0;
//       var assigned = maps[1][k] || 0;
//       return {
//         expoId: e._id,
//         title: e.title,
//         status: e.status,
//         startDate: e.startDate,
//         endDate: e.endDate,
//         booths: { total: totalBooths, assigned: assigned, available: totalBooths - assigned },
//         sessions: maps[2][k] || 0,
//         expoRegistrations: maps[3][k] || 0,
//         sessionRegistrations: maps[4][k] || 0,
//         bookmarks: maps[5][k] || 0,
//         boothVisits: maps[6][k] || 0,
//       };
//     });
//     return res.json({ Page: q.page, Limit: q.limit, Total: total, Report: rows, GeneratedAt: new Date() });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= INBOX (tracker 42) ================= */

// // ---------- Messages sent to organizers (?unread=true) ----------
// router.get("/inbox", async function (req, res) {
//   try {
//     var q = parseQuery(inboxQuerySchema, req, res);
//     if (!q) return;
//     var me = new ObjectId(req.user.id);
//     var mine = { toUserId: { $in: [me, null] } };         // sent to me, or to any organizer
//     var filter = q.unread === "true" ? Object.assign({}, mine, { readAt: null }) : mine;

//     var r = await Promise.all([
//       messages.countDocuments(filter),
//       messages.countDocuments(Object.assign({}, mine, { readAt: null })),
//       messages.aggregate([
//         { $match: filter },
//         { $sort: { createdAt: -1 } },
//         { $skip: (q.page - 1) * q.limit },
//         { $limit: q.limit },
//         { $lookup: { from: "users", localField: "fromUserId", foreignField: "_id", as: "sender" } },
//         { $unwind: { path: "$sender", preserveNullAndEmptyArrays: true } },
//         {
//           $project: {
//             subject: 1, body: 1, createdAt: 1, readAt: 1, fromUserId: 1,
//             fromName: "$sender.name", fromEmail: "$sender.email", fromRole: "$sender.role",
//           },
//         },
//       ]).toArray(),
//     ]);
//     return res.json({ Page: q.page, Limit: q.limit, Total: r[0], Unread: r[1], Messages: r[2] });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Mark one message as read ----------
// router.patch("/inbox/:messageId/read", async function (req, res) {
//   try {
//     var me = new ObjectId(req.user.id);
//     var m = await messages.findOne(
//       { _id: new ObjectId(req.params.messageId), toUserId: { $in: [me, null] } },
//       { projection: { readAt: 1 } }
//     );
//     if (!m) return res.status(404).json({ Message: "Message not found" });
//     if (!m.readAt) await messages.updateOne({ _id: m._id, readAt: null }, { $set: { readAt: new Date() } });
//     return res.json({ Message: "Marked as read" });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= FEEDBACK (tracker 43) ================= */
// router.get("/feedback", async function (req, res) {
//   try {
//     var q = parseQuery(feedbackQuerySchema, req, res);
//     if (!q) return;
//     var filter = q.role ? { role: q.role } : {};
//     var r = await Promise.all([
//       feedback.countDocuments(filter),
//       feedback.aggregate([
//         { $match: filter },
//         { $sort: { createdAt: -1 } },
//         { $skip: (q.page - 1) * q.limit },
//         { $limit: q.limit },
//         { $lookup: { from: "users", localField: "userId", foreignField: "_id", as: "user" } },
//         { $unwind: { path: "$user", preserveNullAndEmptyArrays: true } },
//         {
//           $project: {
//             message: 1, rating: 1, role: 1, createdAt: 1, userId: 1,
//             name: "$user.name", email: "$user.email",
//           },
//         },
//       ]).toArray(),
//     ]);
//     return res.json({ Page: q.page, Limit: q.limit, Total: r[0], Feedback: r[1] });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= SUPPORT REQUESTS (tracker 44, 45) ================= */

// // ---------- List support requests (?status=open) ----------
// router.get("/support-requests", async function (req, res) {
//   try {
//     var q = parseQuery(supportQuerySchema, req, res);
//     if (!q) return;
//     var filter = q.status ? { status: q.status } : {};
//     var r = await Promise.all([
//       supportRequests.countDocuments(filter),
//       supportRequests.aggregate([
//         { $match: filter },
//         { $sort: { createdAt: -1 } },
//         { $skip: (q.page - 1) * q.limit },
//         { $limit: q.limit },
//         { $lookup: { from: "users", localField: "userId", foreignField: "_id", as: "user" } },
//         { $unwind: { path: "$user", preserveNullAndEmptyArrays: true } },
//         {
//           $project: {
//             subject: 1, message: 1, status: 1, createdAt: 1, updatedAt: 1, userId: 1,
//             name: "$user.name", email: "$user.email",
//           },
//         },
//       ]).toArray(),
//     ]);
//     return res.json({ Page: q.page, Limit: q.limit, Total: r[0], SupportRequests: r[1] });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Change status: open / in_progress / resolved ----------
// router.patch("/support-requests/:supportId/status", validate(supportStatusSchema), async function (req, res) {
//   try {
//     var now = new Date();
//     var doc = unwrap(await supportRequests.findOneAndUpdate(
//       { _id: new ObjectId(req.params.supportId) },
//       {
//         $set: {
//           status: req.body.status,
//           updatedAt: now,
//           updatedBy: new ObjectId(req.user.id),
//           resolvedAt: req.body.status === "resolved" ? now : null,
//         },
//       },
//       { returnDocument: "after" }
//     ));
//    }
//     catch (error) {
//     return serverError(res, error);
//   }
// });

// module.exports = router;