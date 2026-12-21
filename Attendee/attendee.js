// ============================================================
// Attendee.js  -  ATTENDEE PANEL  (mounted at /attendee)
//
// Every route in this file requires a JWT whose role is "Attendee"
// (router.use(auth("Attendee"))). New users get this role at register.
//
// Sections: Expo browsing & registration, Exhibitors & booths,
// Sessions, Bookmarks, My schedule, Notifications, Messages,
// Feedback, Support requests.
// ============================================================


var express = require("express");
var rateLimit = require("express-rate-limit");
var { z } = require("zod");
var { MongoClient, ObjectId } = require("mongodb");
var { auth } = require("../Authentication & Authorization/auth");
require("dotenv").config();
var router = express.Router();
/* ================= CONFIG ================= */
var VISIBLE = ["published", "completed"];        // expo statuses an attendee may see
var OID_RE = /^[0-9a-fA-F]{24}$/;
var ISO_DT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/;
var MAX_OPEN_SUPPORT = 20;                       // open support requests per user
var VISIT_GAP_MIN = 30;                          // the same booth page is counted once per 30 minutes per user

/* ================= DB ================= */
var mongoserver = new MongoClient(process.env.MONGO_URL, { maxPoolSize: 20 });
var db = mongoserver.db(process.env.DATABASE_NAME || "EventSphereManagement");
var users = db.collection("users");
var expos = db.collection("expos");
var booths = db.collection("booths");
var sessions = db.collection("expo_sessions");
var registrations = db.collection("registrations");
var bookmarks = db.collection("bookmarks");
var boothVisits = db.collection("booth_visits");
var profiles = db.collection("exhibitor_profiles");
var products = db.collection("exhibitor_products");
var staff = db.collection("booth_staff");
var messages = db.collection("messages");
var feedback = db.collection("feedback");
var supportRequests = db.collection("support_requests");

var ready = (async function () {
  await mongoserver.connect();
  await registrations.createIndex({ userId: 1, expoId: 1, sessionId: 1 }, { unique: true });   // no double registration
  await registrations.createIndex({ sessionId: 1 });
  await registrations.createIndex({ expoId: 1, sessionId: 1 });
  await bookmarks.createIndex({ userId: 1, sessionId: 1 }, { unique: true });                   // no double bookmark
  await bookmarks.createIndex({ expoId: 1 });
  await boothVisits.createIndex({ boothId: 1, createdAt: -1 });
  await boothVisits.createIndex({ userId: 1, boothId: 1, createdAt: -1 });
  await boothVisits.createIndex({ expoId: 1 });
  await messages.createIndex({ toUserId: 1, createdAt: -1 });
  await messages.createIndex({ fromUserId: 1, createdAt: -1 });
  await feedback.createIndex({ createdAt: -1 });
  await supportRequests.createIndex({ status: 1, createdAt: -1 });
  await supportRequests.createIndex({ userId: 1, createdAt: -1 });
})();
ready.catch(function (e) {
  console.error("Attendee DB init failed:", e);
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
router.use(auth("Attendee"));                    // every route below is Attendee only
var actionLimiter = limiter(60, 200);            // register / bookmark
var messageLimiter = limiter(60, 30);            // sending messages
var formLimiter = limiter(60, 10);               // feedback and support requests

// Ids in the URL must look like a MongoDB ObjectId, otherwise 400
["expoId", "sessionId", "boothId", "exhibitorId", "messageId"].forEach(function (name) {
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
var me = function (req) { return new ObjectId(req.user.id); };
var escapeRegex = function (s) { return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); };   // search text is never used as a regex
var containsRx = function (s) { return new RegExp(escapeRegex(s), "i"); };
var exactRx = function (s) { return new RegExp("^" + escapeRegex(s) + "$", "i"); };
var expoOpen = function (expo) { return expo.status === "published" && expo.endDate > new Date(); };

/* ================= VALIDATION ================= */
var validate = function (schema) {
  return function (req, res, next) {
    var r = schema.safeParse(req.body);
    if (!r.success) {
      return res.status(400).json({ Message: "Validation failed", Errors: r.error.issues.map(function (i) { return i.message; }) });
    }
    req.body = r.data;
    next();
  };
};
function parseQuery(schema, req, res) {
  var q = schema.safeParse(req.query);
  if (!q.success) {
    res.status(400).json({ Message: "Invalid query", Errors: q.error.issues.map(function (i) { return i.message; }) });
    return null;
  }
  return q.data;
}

var noTags = function (v) { return !/[<>]/.test(v); };
var tagMsg = "Characters < and > are not allowed";
var shortText = function (min, max) { return z.string().trim().min(min).max(max).refine(noTags, tagMsg); };
var oidField = z.string().regex(OID_RE, "Invalid id");
var searchText = z.string().trim().max(50);
var isoDateTime = z.string()
  .regex(ISO_DT_RE, "Use ISO date-time with timezone, e.g. 2027-03-15T09:00:00Z")
  .refine(function (v) { return !isNaN(Date.parse(v)); }, "Invalid date")
  .transform(function (v) { return new Date(v); });

var pageFields = {
  page: z.coerce.number().int().min(1).max(100000).default(1),
  limit: z.coerce.number().int().min(1).max(50).default(20),
};
var expoListQuerySchema = z.object(Object.assign({}, pageFields, {
  q: searchText.optional(),
  when: z.enum(["upcoming", "past", "all"]).default("all"),
}));
var exhibitorQuerySchema = z.object(Object.assign({}, pageFields, {
  q: searchText.optional(),
  category: z.string().trim().max(60).optional(),
}));
var sessionQuerySchema = z.object({
  page: z.coerce.number().int().min(1).max(100000).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(100),
  q: searchText.optional(),
  topic: z.string().trim().max(100).optional(),
  from: isoDateTime.optional(),                    // sessions that start at or after this time
  to: isoDateTime.optional(),                      // sessions that start before this time
});
var myScheduleQuerySchema = z.object({ expoId: oidField.optional() });
var notificationQuerySchema = z.object({ hours: z.coerce.number().int().min(1).max(72).default(24) });
var messageQuerySchema = z.object(Object.assign({}, pageFields, { box: z.enum(["inbox", "sent"]).default("inbox") }));
var supportQuerySchema = z.object(Object.assign({}, pageFields, { status: z.enum(["open", "in_progress", "resolved"]).optional() }));

var messageSchema = z.object({
  toUserId: oidField.nullable().optional(),                        // empty = send to the organizers
  subject: shortText(2, 150),
  body: z.string().trim().min(1).max(5000).refine(noTags, tagMsg),
}).strict();
var feedbackSchema = z.object({
  message: z.string().trim().min(3).max(2000).refine(noTags, tagMsg),
  rating: z.number().int().min(1).max(5).optional(),
}).strict();
var supportSchema = z.object({
  subject: shortText(2, 150),
  message: z.string().trim().min(3).max(3000).refine(noTags, tagMsg),
}).strict();

/* ================= LOADERS AND VIEWS ================= */
// expo from :expoId, only if an attendee may see it
async function withExpo(req, res, next) {
  try {
    var expo = await expos.findOne({ _id: new ObjectId(req.params.expoId), status: { $in: VISIBLE } });
    if (!expo) return res.status(404).json({ Message: "Expo not found" });
    req.expo = expo;
    next();
  } catch (error) {
    return serverError(res, error);
  }
}

// session from :sessionId together with its (visible) expo. Sends 404 and returns null if not found.
async function loadSession(req, res) {
  var s = await sessions.findOne({ _id: new ObjectId(req.params.sessionId) });
  var expo = s ? await expos.findOne({ _id: s.expoId, status: { $in: VISIBLE } }) : null;
  if (!s || !expo) {
    res.status(404).json({ Message: "Session not found" });
    return null;
  }
  return { session: s, expo: expo };
}

var expoView = function (e) {
  return { id: e._id, title: e.title, description: e.description, theme: e.theme, location: e.location, startDate: e.startDate, endDate: e.endDate, status: e.status };
};

var sessionView = function (s) {
  var sp = s.speaker || {};
  return {
    id: s._id, expoId: s.expoId, title: s.title, description: s.description, topic: s.topic,
    speaker: { name: sp.name, bio: sp.bio || "", company: sp.company || "" },
    location: s.location, startTime: s.startTime, endTime: s.endTime, capacity: s.capacity || null,
  };
};

// adds registered / bookmarked / seats left to a list of sessions
async function decorate(uid, list) {
  if (!list.length) return [];
  var ids = list.map(function (s) { return s._id; });
  var r = await Promise.all([
    registrations.aggregate([{ $match: { sessionId: { $in: ids } } }, { $group: { _id: "$sessionId", n: { $sum: 1 } } }]).toArray(),
    registrations.find({ userId: uid, sessionId: { $in: ids } }).project({ sessionId: 1 }).toArray(),
    bookmarks.find({ userId: uid, sessionId: { $in: ids } }).project({ sessionId: 1 }).toArray(),
  ]);
  var counts = {}, mineReg = {}, mineBm = {};
  r[0].forEach(function (x) { counts[String(x._id)] = x.n; });
  r[1].forEach(function (x) { mineReg[String(x.sessionId)] = true; });
  r[2].forEach(function (x) { mineBm[String(x.sessionId)] = true; });
  return list.map(function (s) {
    var k = String(s._id);
    var n = counts[k] || 0;
    return Object.assign(sessionView(s), {
      registeredCount: n,
      seatsLeft: s.capacity ? Math.max(0, s.capacity - n) : null,
      registered: !!mineReg[k],
      bookmarked: !!mineBm[k],
    });
  });
}

// the user ids (as ObjectId) of sessions I registered for or bookmarked, without duplicates
async function mySessionIds(uid, expoId) {
  var regFilter = { userId: uid, sessionId: { $ne: null } };
  var bmFilter = { userId: uid };
  if (expoId) { regFilter.expoId = expoId; bmFilter.expoId = expoId; }
  var r = await Promise.all([
    registrations.find(regFilter).project({ sessionId: 1 }).limit(500).toArray(),
    bookmarks.find(bmFilter).project({ sessionId: 1 }).limit(500).toArray(),
  ]);
  var seen = {}, out = [];
  r[0].concat(r[1]).forEach(function (d) {
    var k = String(d.sessionId);
    if (!seen[k]) { seen[k] = true; out.push(d.sessionId); }
  });
  return out;
}

// ==========================================
// EXPO BROWSING & REGISTRATION APIs
// ==========================================

/* ================= EXPOS ================= */

// ---------- List expos (?when=upcoming|past|all&q=text&page=1&limit=20) ----------
// GET /attendee/expos
// API Name : List Expos
// Purpose  : Lists published / completed expos (?when=upcoming|past|all&q=&page=&limit=) and whether the Attendee is registered.
// Role     : Attendee (Bearer token)

router.get("/expos", async function (req, res) {
  try {
    var q = parseQuery(expoListQuerySchema, req, res);
    if (!q) return;

    var now = new Date();

    // Only show published and completed expos
    var filter = {
      status: { $in: VISIBLE }
    };

    // Filter upcoming or past expos
    if (q.when === "upcoming") {
      filter.endDate = { $gte: now };
    }

    if (q.when === "past") {
      filter.endDate = { $lt: now };
    }

    // Search expos
    if (q.q) {
      var rx = containsRx(q.q);

      filter.$or = [
        { title: rx },
        { theme: rx },
        { location: rx }
      ];
    }

    // Total expos count
    var total = await expos.countDocuments(filter);

    // Fetch expos
    var list = await expos.find(filter)
      .sort({ startDate: q.when === "past" ? -1 : 1 })
      .skip((q.page - 1) * q.limit)
      .limit(q.limit)
      .toArray();

    // Get logged-in attendee's registrations
    var ids = list.map(function (e) {
      return e._id;
    });

    var mine = ids.length
      ? await registrations.find({
          userId: me(req),
          expoId: { $in: ids },
          sessionId: null
        }).project({ expoId: 1 }).toArray()
      : [];

    var regSet = {};

    mine.forEach(function (x) {
      regSet[String(x.expoId)] = true;
    });

    return res.json({
      Page: q.page,
      Limit: q.limit,
      Total: total,
      TotalPages: Math.ceil(total / q.limit),
      Expos: list.map(function (e) {
        return Object.assign(
          expoView(e),
          {
            registered: !!regSet[String(e._id)]
          }
        );
      })
    });

  } catch (error) {
    return serverError(res, error);
  }
});


// ---------- One expo (details) ----------
// GET /attendee/expos/:expoId
// API Name : Get Expo Details
// Purpose  : One expo with booth, exhibitor and session counts, registration status and whether registration is open.
// Role     : Attendee (Bearer token)
router.get("/expos/:expoId", withExpo, async function (req, res) {
  try {
    var e = req.expo;
    var r = await Promise.all([
      booths.countDocuments({ expoId: e._id }),
      booths.countDocuments({ expoId: e._id, exhibitorId: { $ne: null } }),
      sessions.countDocuments({ expoId: e._id }),
      registrations.findOne({ userId: me(req), expoId: e._id, sessionId: null }, { projection: { _id: 1 } }),
    ]);
    return res.json({
      Expo: expoView(e),
      Booths: r[0],
      Exhibitors: r[1],
      Sessions: r[2],
      Registered: !!r[3],
      RegistrationOpen: expoOpen(e),
    });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Floor plan: every booth with its position and who is in it ----------
// GET /attendee/expos/:expoId/floor-plan
// API Name : Expo Floor Plan
// Purpose  : Every booth with its position, status (taken / available) and exhibitor.
// Role     : Attendee (Bearer token)
router.get("/expos/:expoId/floor-plan", withExpo, async function (req, res) {
  try {
    var list = await booths.find({ expoId: req.expo._id })
      .project({ boothNumber: 1, size: 1, x: 1, y: 1, width: 1, height: 1, exhibitorId: 1, companyName: 1, display: 1 })
      .sort({ boothNumber: 1 })
      .limit(500)
      .toArray();
    return res.json({
      Expo: { id: req.expo._id, title: req.expo.title },
      FloorPlan: req.expo.floorPlan,
      Booths: list.map(function (b) {
        return {
          id: b._id, boothNumber: b.boothNumber, size: b.size,
          x: b.x, y: b.y, width: b.width, height: b.height,
          status: b.exhibitorId ? "taken" : "available",
          exhibitor: b.exhibitorId ? { id: b.exhibitorId, companyName: b.companyName } : null,
          title: (b.display && b.display.title) || null,
        };
      }),
    });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Register for the expo / cancel the registration ----------
// POST /attendee/expos/:expoId/register
// API Name : Register For Expo
// Purpose  : Registers the Attendee for the expo (only while the expo is open).
// Role     : Attendee (Bearer token)
router.post("/expos/:expoId/register", actionLimiter, withExpo, async function (req, res) {
  try {
    if (!expoOpen(req.expo)) return res.status(409).json({ Message: "Registration is closed for this expo" });
    await registrations.insertOne({ userId: me(req), expoId: req.expo._id, sessionId: null, createdAt: new Date() });
    return res.status(201).json({ Message: "Registered for the expo" });
  } catch (error) {
    if (error && error.code === 11000) return res.status(409).json({ Message: "You are already registered for this expo" });
    return serverError(res, error);
  }
});

// DELETE /attendee/expos/:expoId/register
// API Name : Cancel Expo Registration
// Purpose  : Cancels the expo registration and also the Attendee's session seats in that expo.
// Role     : Attendee (Bearer token)
router.delete("/expos/:expoId/register", actionLimiter, withExpo, async function (req, res) {
  try {
    var uid = me(req);
    var del = await registrations.deleteOne({ userId: uid, expoId: req.expo._id, sessionId: null });
    if (del.deletedCount !== 1) return res.status(404).json({ Message: "You are not registered for this expo" });
    await registrations.deleteMany({ userId: uid, expoId: req.expo._id, sessionId: { $ne: null } });   // session seats go back too
    return res.json({ Message: "Registration cancelled" });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// EXHIBITOR & BOOTH BROWSING APIs
// ==========================================

/* ================= EXHIBITORS (search, profile, booth) ================= */

// ---------- Search and filter the exhibitors of an expo (?q=text&category=name) ----------
// GET /attendee/expos/:expoId/exhibitors
// API Name : Search Exhibitors Of An Expo
// Purpose  : Searches / filters exhibitors of an expo (?q=&category=&page=&limit=).
// Role     : Attendee (Bearer token)
router.get("/expos/:expoId/exhibitors", withExpo, async function (req, res) {
  try {
    var q = parseQuery(exhibitorQuerySchema, req, res);
    if (!q) return;
    var and = [];
    if (q.category) and.push({ "profile.category": exactRx(q.category) });
    if (q.q) {
      var rx = containsRx(q.q);
      and.push({
        $or: [
          { companyName: rx }, { "profile.companyName": rx }, { "profile.description": rx }, { "profile.category": rx },
          { "display.title": rx }, { "prods.name": rx }, { "prods.category": rx }, { "prods.description": rx },
        ],
      });
    }
    var pipeline = [
      { $match: { expoId: req.expo._id, exhibitorId: { $ne: null } } },
      { $lookup: { from: "exhibitor_profiles", localField: "exhibitorId", foreignField: "userId", as: "profile" } },
      { $unwind: { path: "$profile", preserveNullAndEmptyArrays: true } },
      { $lookup: { from: "exhibitor_products", localField: "exhibitorId", foreignField: "userId", as: "prods" } },
    ];
    if (and.length) pipeline.push({ $match: { $and: and } });
    pipeline.push({ $sort: { companyName: 1 } });
    pipeline.push({
      $facet: {
        total: [{ $count: "n" }],
        items: [
          { $skip: (q.page - 1) * q.limit },
          { $limit: q.limit },
          {
            $project: {
              boothId: "$_id", boothNumber: 1, x: 1, y: 1, width: 1, height: 1, exhibitorId: 1,
              companyName: { $ifNull: ["$profile.companyName", "$companyName"] },
              category: "$profile.category",
              description: { $substrCP: [{ $ifNull: ["$profile.description", ""] }, 0, 200] },
              logoUrl: "$profile.logoUrl",
              boothTitle: "$display.title",
              products: { $slice: [{ $map: { input: "$prods", as: "p", in: { name: "$$p.name", type: "$$p.type" } } }, 5] },
            },
          },
        ],
      },
    });
    var r = await booths.aggregate(pipeline).toArray();
    var total = r[0] && r[0].total[0] ? r[0].total[0].n : 0;
    return res.json({ Page: q.page, Limit: q.limit, Total: total, Exhibitors: r[0] ? r[0].items : [] });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Categories to use as a filter ----------
// GET /attendee/expos/:expoId/categories
// API Name : Exhibitor Categories
// Purpose  : Exhibitor categories of an expo, to use as a filter.
// Role     : Attendee (Bearer token)
router.get("/expos/:expoId/categories", withExpo, async function (req, res) {
  try {
    var list = await booths.aggregate([
      { $match: { expoId: req.expo._id, exhibitorId: { $ne: null } } },
      { $lookup: { from: "exhibitor_profiles", localField: "exhibitorId", foreignField: "userId", as: "profile" } },
      { $unwind: "$profile" },
      { $match: { "profile.category": { $exists: true, $ne: "" } } },
      { $group: { _id: "$profile.category", exhibitors: { $sum: 1 } } },
      { $sort: { _id: 1 } },
      { $limit: 100 },
    ]).toArray();
    return res.json({ Categories: list.map(function (c) { return { name: c._id, exhibitors: c.exhibitors }; }) });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Public profile of one exhibitor (only if it has a booth in a visible expo) ----------
// GET /attendee/exhibitors/:exhibitorId
// API Name : Exhibitor Public Profile
// Purpose  : Public profile, booths, products and staff names of one exhibitor.
// Role     : Attendee (Bearer token)
router.get("/exhibitors/:exhibitorId", async function (req, res) {
  try {
    var exId = new ObjectId(req.params.exhibitorId);
    var user = await users.findOne({ _id: exId, role: "Exhibitor", status: "active" }, { projection: { _id: 1 } });
    if (!user) return res.status(404).json({ Message: "Exhibitor not found" });

    var myBooths = await booths.aggregate([
      { $match: { exhibitorId: exId } },
      { $lookup: { from: "expos", localField: "expoId", foreignField: "_id", as: "expo" } },
      { $unwind: "$expo" },
      { $match: { "expo.status": { $in: VISIBLE } } },
      { $limit: 20 },
      { $project: { boothNumber: 1, x: 1, y: 1, width: 1, height: 1, display: 1, expoId: 1, companyName: 1, expoTitle: "$expo.title" } },
    ]).toArray();
    if (!myBooths.length) return res.status(404).json({ Message: "Exhibitor not found" });

    var r = await Promise.all([
      profiles.findOne({ userId: exId }),
      products.find({ userId: exId }).sort({ createdAt: -1 }).limit(50).toArray(),
      staff.find({ userId: exId }).project({ name: 1, position: 1 }).limit(20).toArray(),
    ]);
    var p = r[0] || {};
    return res.json({
      Exhibitor: {
        id: exId,
        companyName: p.companyName || myBooths[0].companyName,
        description: p.description || "", category: p.category || "", website: p.website || "", logoUrl: p.logoUrl || "",
        contactEmail: p.contactEmail || "", contactPhone: p.contactPhone || "", address: p.address || "",
      },
      Booths: myBooths.map(function (b) {
        return {
          id: b._id, expoId: b.expoId, expoTitle: b.expoTitle, boothNumber: b.boothNumber,
          location: { x: b.x, y: b.y, width: b.width, height: b.height }, display: b.display || {},
        };
      }),
      Products: r[1].map(function (x) { return { id: x._id, name: x.name, type: x.type, description: x.description, category: x.category, price: x.price }; }),
      Staff: r[2].map(function (x) { return { name: x.name, position: x.position }; }),   // no staff phone or email here
    });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- One booth (opening it is counted as a booth visit for the organizer's traffic report) ----------
// GET /attendee/booths/:boothId
// API Name : Booth Details (counts a Booth Visit)
// Purpose  : Booth page with exhibitor, products and staff. Opening it records a booth visit (once per 30 minutes per user).
// Role     : Attendee (Bearer token)
router.get("/booths/:boothId", async function (req, res) {
  try {
    var uid = me(req);
    var boothId = new ObjectId(req.params.boothId);
    var booth = await booths.findOne({ _id: boothId });
    var expo = booth && booth.exhibitorId ? await expos.findOne({ _id: booth.expoId, status: { $in: VISIBLE } }) : null;
    if (!booth || !booth.exhibitorId || !expo) return res.status(404).json({ Message: "Booth not found" });

    try {                                                  // a counting problem must never break the page
      var since = new Date(Date.now() - VISIT_GAP_MIN * 60 * 1000);
      var recent = await boothVisits.findOne({ userId: uid, boothId: boothId, createdAt: { $gt: since } }, { projection: { _id: 1 } });
      if (!recent) await boothVisits.insertOne({ userId: uid, expoId: booth.expoId, boothId: boothId, createdAt: new Date() });
    } catch (e) {
      console.error("Booth visit not saved:", e);
    }

    var r = await Promise.all([
      profiles.findOne({ userId: booth.exhibitorId }),
      products.find({ userId: booth.exhibitorId }).sort({ createdAt: -1 }).limit(20).toArray(),
      staff.find({ userId: booth.exhibitorId, $or: [{ boothId: boothId }, { boothId: null }] }).project({ name: 1, position: 1 }).limit(20).toArray(),
    ]);
    var p = r[0] || {};
    return res.json({
      Booth: {
        id: booth._id, boothNumber: booth.boothNumber, size: booth.size,
        location: { x: booth.x, y: booth.y, width: booth.width, height: booth.height },
        display: booth.display || {},
      },
      Expo: { id: expo._id, title: expo.title },
      Exhibitor: {
        id: booth.exhibitorId, companyName: p.companyName || booth.companyName,
        category: p.category || "", logoUrl: p.logoUrl || "", website: p.website || "",
      },
      Products: r[1].map(function (x) { return { id: x._id, name: x.name, type: x.type, description: x.description, price: x.price }; }),
      Staff: r[2].map(function (x) { return { name: x.name, position: x.position }; }),
    });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// SESSION, REGISTRATION & BOOKMARK APIs
// ==========================================

/* ================= SCHEDULE (sessions) ================= */

// ---------- Schedule of an expo (?from=&to=&topic=&q=) ----------
// GET /attendee/expos/:expoId/sessions
// API Name : Expo Schedule
// Purpose  : Sessions of an expo (?from=&to=&topic=&q=&page=&limit=) with registered / bookmarked flags and seats left.
// Role     : Attendee (Bearer token)
router.get("/expos/:expoId/sessions", withExpo, async function (req, res) {
  try {
    var q = parseQuery(sessionQuerySchema, req, res);
    if (!q) return;
    var filter = { expoId: req.expo._id };
    if (q.from || q.to) {
      filter.startTime = {};
      if (q.from) filter.startTime.$gte = q.from;
      if (q.to) filter.startTime.$lt = q.to;
    }
    if (q.topic) filter.topic = exactRx(q.topic);
    if (q.q) {
      var rx = containsRx(q.q);
      filter.$or = [{ title: rx }, { topic: rx }, { "speaker.name": rx }];
    }
    var total = await sessions.countDocuments(filter);
    var list = await sessions.find(filter)
      .sort({ startTime: 1 })
      .skip((q.page - 1) * q.limit)
      .limit(q.limit)
      .toArray();
    return res.json({ Page: q.page, Limit: q.limit, Total: total, Sessions: await decorate(me(req), list) });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- One session ----------
// GET /attendee/sessions/:sessionId
// API Name : Get Session
// Purpose  : One session with seats left and the Attendee's registered / bookmarked flags.
// Role     : Attendee (Bearer token)
router.get("/sessions/:sessionId", async function (req, res) {
  try {
    var ctx = await loadSession(req, res);
    if (!ctx) return;
    var list = await decorate(me(req), [ctx.session]);
    return res.json({ Session: list[0], RegistrationOpen: expoOpen(ctx.expo) });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Register for a session (this also registers you for its expo) ----------
// POST /attendee/sessions/:sessionId/register
// API Name : Register For Session
// Purpose  : Registers for a session (also registers for its expo). Fails if the session is full or ended; warns on time overlap.
// Role     : Attendee (Bearer token)
router.post("/sessions/:sessionId/register", actionLimiter, async function (req, res) {
  try {
    var ctx = await loadSession(req, res);
    if (!ctx) return;
    var s = ctx.session;
    var uid = me(req);
    if (!expoOpen(ctx.expo)) return res.status(409).json({ Message: "Registration is closed for this expo" });
    if (s.endTime <= new Date()) return res.status(409).json({ Message: "This session has already ended" });

    // the expo registration comes with the first session (ignore it if it already exists)
    try {
      await registrations.updateOne(
        { userId: uid, expoId: s.expoId, sessionId: null },
        { $setOnInsert: { createdAt: new Date() } },
        { upsert: true }
      );
    } catch (e) {
      if (!(e && e.code === 11000)) throw e;
    }

    var ins = await registrations.insertOne({ userId: uid, expoId: s.expoId, sessionId: s._id, createdAt: new Date() });

    // seats: my position in the line must be inside the capacity, otherwise I give the seat back
    if (s.capacity) {
      var position = await registrations.countDocuments({ sessionId: s._id, _id: { $lte: ins.insertedId } });
      if (position > s.capacity) {
        await registrations.deleteOne({ _id: ins.insertedId });
        return res.status(409).json({ Message: "This session is full" });
      }
    }

    // soft warning when another registered session overlaps in time
    var out = { Message: "Registered for the session" };
    var others = await registrations.find({ userId: uid, expoId: s.expoId, sessionId: { $nin: [null, s._id] } }).project({ sessionId: 1 }).limit(200).toArray();
    if (others.length) {
      var clash = await sessions.findOne(
        { _id: { $in: others.map(function (o) { return o.sessionId; }) }, startTime: { $lt: s.endTime }, endTime: { $gt: s.startTime } },
        { projection: { title: 1 } }
      );
      if (clash) out.Warning = "This overlaps in time with \"" + clash.title + "\"";
    }
    return res.status(201).json(out);
  } catch (error) {
    if (error && error.code === 11000) return res.status(409).json({ Message: "You are already registered for this session" });
    return serverError(res, error);
  }
});

// DELETE /attendee/sessions/:sessionId/register
// API Name : Cancel Session Registration
// Purpose  : Cancels the Attendee's registration for a session.
// Role     : Attendee (Bearer token)
router.delete("/sessions/:sessionId/register", actionLimiter, async function (req, res) {
  try {
    var del = await registrations.deleteOne({ userId: me(req), sessionId: new ObjectId(req.params.sessionId) });
    if (del.deletedCount !== 1) return res.status(404).json({ Message: "You are not registered for this session" });
    return res.json({ Message: "Registration cancelled" });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Bookmark / remove bookmark ----------
// POST /attendee/sessions/:sessionId/bookmark
// API Name : Bookmark Session
// Purpose  : Bookmarks a session.
// Role     : Attendee (Bearer token)
router.post("/sessions/:sessionId/bookmark", actionLimiter, async function (req, res) {
  try {
    var ctx = await loadSession(req, res);
    if (!ctx) return;
    await bookmarks.insertOne({ userId: me(req), expoId: ctx.session.expoId, sessionId: ctx.session._id, createdAt: new Date() });
    return res.status(201).json({ Message: "Bookmarked" });
  } catch (error) {
    if (error && error.code === 11000) return res.status(409).json({ Message: "Already bookmarked" });
    return serverError(res, error);
  }
});

// DELETE /attendee/sessions/:sessionId/bookmark
// API Name : Remove Session Bookmark
// Purpose  : Removes a session bookmark.
// Role     : Attendee (Bearer token)
router.delete("/sessions/:sessionId/bookmark", actionLimiter, async function (req, res) {
  try {
    var del = await bookmarks.deleteOne({ userId: me(req), sessionId: new ObjectId(req.params.sessionId) });
    if (del.deletedCount !== 1) return res.status(404).json({ Message: "Bookmark not found" });
    return res.json({ Message: "Bookmark removed" });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// MY REGISTRATIONS, MY SCHEDULE & NOTIFICATION APIs
// ==========================================

/* ================= MY REGISTRATIONS, MY SCHEDULE, NOTIFICATIONS ================= */

// ---------- Expos I registered for ----------
// GET /attendee/my/registrations
// API Name : My Expo Registrations
// Purpose  : Expos the Attendee has registered for.
// Role     : Attendee (Bearer token)
router.get("/my/registrations", async function (req, res) {
  try {
    var list = await registrations.aggregate([
      { $match: { userId: me(req), sessionId: null } },
      { $sort: { createdAt: -1 } },
      { $limit: 100 },
      { $lookup: { from: "expos", localField: "expoId", foreignField: "_id", as: "expo" } },
      { $unwind: "$expo" },
      { $match: { "expo.status": { $in: VISIBLE } } },
      { $project: { registeredAt: "$createdAt", expoId: 1, title: "$expo.title", location: "$expo.location", startDate: "$expo.startDate", endDate: "$expo.endDate" } },
    ]).toArray();
    return res.json({ Expos: list });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- My schedule: sessions I registered for or bookmarked (?expoId=) ----------
// GET /attendee/my/schedule
// API Name : My Schedule
// Purpose  : Sessions the Attendee registered for or bookmarked (?expoId=).
// Role     : Attendee (Bearer token)
router.get("/my/schedule", async function (req, res) {
  try {
    var q = parseQuery(myScheduleQuerySchema, req, res);
    if (!q) return;
    var uid = me(req);
    var ids = await mySessionIds(uid, q.expoId ? new ObjectId(q.expoId) : null);
    if (!ids.length) return res.json({ Sessions: [] });
    var list = await sessions.find({ _id: { $in: ids } }).sort({ startTime: 1 }).limit(500).toArray();
    return res.json({ Sessions: await decorate(uid, list) });
  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- Notifications (call it every minute or so): reminders, schedule changes, unread messages ----------
// GET /attendee/notifications
// API Name : My Notifications
// Purpose  : Session reminders, schedule changes and unread-message count (?hours=1..72).
// Role     : Attendee (Bearer token)
router.get("/notifications", async function (req, res) {
  try {
    var q = parseQuery(notificationQuerySchema, req, res);
    if (!q) return;
    var uid = me(req);
    var now = new Date();
    var until = new Date(now.getTime() + q.hours * 60 * 60 * 1000);
    var recent = new Date(now.getTime() - 48 * 60 * 60 * 1000);
    var ids = await mySessionIds(uid, null);

    var r = await Promise.all([
      ids.length ? sessions.find({ _id: { $in: ids }, startTime: { $gte: now, $lte: until } }).sort({ startTime: 1 }).limit(50).toArray() : [],
      ids.length
        ? sessions.find({ _id: { $in: ids }, endTime: { $gt: now }, updatedAt: { $gte: recent }, $expr: { $gt: ["$updatedAt", "$createdAt"] } }).limit(50).toArray()
        : [],
      messages.countDocuments({ toUserId: uid, readAt: null }),
    ]);
    return res.json({
      Reminders: r[0].map(function (s) {
        return { type: "reminder", sessionId: s._id, title: s.title, location: s.location, startTime: s.startTime, minutesLeft: Math.max(0, Math.round((s.startTime - now) / 60000)) };
      }),
      ScheduleChanges: r[1].map(function (s) {
        return { type: "schedule_changed", sessionId: s._id, title: s.title, location: s.location, startTime: s.startTime, endTime: s.endTime, updatedAt: s.updatedAt };
      }),
      UnreadMessages: r[2],
      GeneratedAt: now,
    });
  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// MESSAGE APIs
// ==========================================

/* ================= MESSAGES (to organizers or exhibitors) ================= */

// An attendee may message: the organizers (no toUserId), an exhibitor who has a booth in a published expo,
// or an exhibitor who already wrote to me (a reply).
async function canMessageExhibitor(uid, toId) {
  var target = await users.findOne({ _id: toId, role: "Exhibitor", status: "active" }, { projection: { _id: 1 } });
  if (!target) return false;
  var wrote = await messages.findOne({ fromUserId: toId, toUserId: uid }, { projection: { _id: 1 } });
  if (wrote) return true;
  var expoIds = await booths.distinct("expoId", { exhibitorId: toId });
  if (!expoIds.length) return false;
  var open = await expos.findOne({ _id: { $in: expoIds }, status: "published" }, { projection: { _id: 1 } });
  return !!open;
}

// POST /attendee/messages
// API Name : Send Message
// Purpose  : Sends a message to the organizers (no toUserId) or to an exhibitor of a published expo.
// Role     : Attendee (Bearer token)
router.post("/messages", messageLimiter, validate(messageSchema), async function (req, res) {
  try {
    var uid = me(req);
    var to = req.body.toUserId ? new ObjectId(req.body.toUserId) : null;
    if (to && !(await canMessageExhibitor(uid, to))) {
      return res.status(403).json({ Message: "You can only message the organizers or exhibitors of a published expo" });
    }
    var r = await messages.insertOne({
      fromUserId: uid,
      fromRole: "Attendee",
      toUserId: to,
      subject: req.body.subject,
      body: req.body.body,
      createdAt: new Date(),
      readAt: null,
    });
    return res.status(201).json({ Message: "Message sent", MessageId: r.insertedId });
  } catch (error) {
    return serverError(res, error);
  }
});

// GET /attendee/messages
// API Name : List My Messages
// Purpose  : Inbox or sent messages (?box=inbox|sent&page=&limit=) with the unread count.
// Role     : Attendee (Bearer token)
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

// PATCH /attendee/messages/:messageId/read
// API Name : Mark Message As Read
// Purpose  : Marks one received message as read.
// Role     : Attendee (Bearer token)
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

// ==========================================
// FEEDBACK & SUPPORT REQUEST APIs
// ==========================================

/* ================= FEEDBACK AND SUPPORT ================= */

// POST /attendee/feedback
// API Name : Send Feedback
// Purpose  : Submits feedback (message and optional rating 1-5).
// Role     : Attendee (Bearer token)
router.post("/feedback", formLimiter, validate(feedbackSchema), async function (req, res) {
  try {
    await feedback.insertOne({
      userId: me(req),
      role: "Attendee",
      message: req.body.message,
      rating: req.body.rating === undefined ? null : req.body.rating,
      createdAt: new Date(),
    });
    return res.status(201).json({ Message: "Thank you for your feedback" });
  } catch (error) {
    return serverError(res, error);
  }
});

// POST /attendee/support-requests
// API Name : Create Support Request
// Purpose  : Creates a support request (max 20 open at a time).
// Role     : Attendee (Bearer token)
router.post("/support-requests", formLimiter, validate(supportSchema), async function (req, res) {
  try {
    var uid = me(req);
    var open = await supportRequests.countDocuments({ userId: uid, status: { $in: ["open", "in_progress"] } });
    if (open >= MAX_OPEN_SUPPORT) return res.status(409).json({ Message: "You already have " + open + " open support requests" });
    var now = new Date();
    var doc = { userId: uid, subject: req.body.subject, message: req.body.message, status: "open", createdAt: now, updatedAt: now };
    var r = await supportRequests.insertOne(doc);
    return res.status(201).json({ Message: "Support request created", SupportId: r.insertedId, Status: "open" });
  } catch (error) {
    return serverError(res, error);
  }
});

// GET /attendee/support-requests
// API Name : List My Support Requests
// Purpose  : Lists the Attendee's own support requests (?status=&page=&limit=).
// Role     : Attendee (Bearer token)
router.get("/support-requests", async function (req, res) {
  try {
    var q = parseQuery(supportQuerySchema, req, res);
    if (!q) return;
    var filter = { userId: me(req) };
    if (q.status) filter.status = q.status;
    var total = await supportRequests.countDocuments(filter);
    var list = await supportRequests.find(filter)
      .sort({ createdAt: -1 })
      .skip((q.page - 1) * q.limit)
      .limit(q.limit)
      .project({ subject: 1, message: 1, status: 1, createdAt: 1, updatedAt: 1 })
      .toArray();
    return res.json({ Page: q.page, Limit: q.limit, Total: total, Requests: list });
  } catch (error) {
    return serverError(res, error);
  }
});

module.exports = router;

//Attendee Old APIs 

// var express = require("express");
// var rateLimit = require("express-rate-limit");
// var { z } = require("zod");
// var { MongoClient, ObjectId } = require("mongodb");
// var { auth } = require("../Authentication & Authorization/auth");
// require("dotenv").config();
// var router = express.Router();
// /* ================= CONFIG ================= */
// var VISIBLE = ["published", "completed"];        // expo statuses an attendee may see
// var OID_RE = /^[0-9a-fA-F]{24}$/;
// var ISO_DT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/;
// var MAX_OPEN_SUPPORT = 20;                       // open support requests per user
// var VISIT_GAP_MIN = 30;                          // the same booth page is counted once per 30 minutes per user

// /* ================= DB ================= */
// var mongoserver = new MongoClient(process.env.MONGO_URL, { maxPoolSize: 20 });
// var db = mongoserver.db(process.env.DATABASE_NAME || "EventSphereManagement");
// var users = db.collection("users");
// var expos = db.collection("expos");
// var booths = db.collection("booths");
// var sessions = db.collection("expo_sessions");
// var registrations = db.collection("registrations");
// var bookmarks = db.collection("bookmarks");
// var boothVisits = db.collection("booth_visits");
// var profiles = db.collection("exhibitor_profiles");
// var products = db.collection("exhibitor_products");
// var staff = db.collection("booth_staff");
// var messages = db.collection("messages");
// var feedback = db.collection("feedback");
// var supportRequests = db.collection("support_requests");

// var ready = (async function () {
//   await mongoserver.connect();
//   await registrations.createIndex({ userId: 1, expoId: 1, sessionId: 1 }, { unique: true });   // no double registration
//   await registrations.createIndex({ sessionId: 1 });
//   await registrations.createIndex({ expoId: 1, sessionId: 1 });
//   await bookmarks.createIndex({ userId: 1, sessionId: 1 }, { unique: true });                   // no double bookmark
//   await bookmarks.createIndex({ expoId: 1 });
//   await boothVisits.createIndex({ boothId: 1, createdAt: -1 });
//   await boothVisits.createIndex({ userId: 1, boothId: 1, createdAt: -1 });
//   await boothVisits.createIndex({ expoId: 1 });
//   await messages.createIndex({ toUserId: 1, createdAt: -1 });
//   await messages.createIndex({ fromUserId: 1, createdAt: -1 });
//   await feedback.createIndex({ createdAt: -1 });
//   await supportRequests.createIndex({ status: 1, createdAt: -1 });
//   await supportRequests.createIndex({ userId: 1, createdAt: -1 });
// })();
// ready.catch(function (e) {
//   console.error("Attendee DB init failed:", e);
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
// router.use(auth("Attendee"));                    // every route below is Attendee only
// var actionLimiter = limiter(60, 200);            // register / bookmark
// var messageLimiter = limiter(60, 30);            // sending messages
// var formLimiter = limiter(60, 10);               // feedback and support requests

// // Ids in the URL must look like a MongoDB ObjectId, otherwise 400
// ["expoId", "sessionId", "boothId", "exhibitorId", "messageId"].forEach(function (name) {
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
// var me = function (req) { return new ObjectId(req.user.id); };
// var escapeRegex = function (s) { return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); };   // search text is never used as a regex
// var containsRx = function (s) { return new RegExp(escapeRegex(s), "i"); };
// var exactRx = function (s) { return new RegExp("^" + escapeRegex(s) + "$", "i"); };
// var expoOpen = function (expo) { return expo.status === "published" && expo.endDate > new Date(); };

// /* ================= VALIDATION ================= */
// var validate = function (schema) {
//   return function (req, res, next) {
//     var r = schema.safeParse(req.body);
//     if (!r.success) {
//       return res.status(400).json({ Message: "Validation failed", Errors: r.error.issues.map(function (i) { return i.message; }) });
//     }
//     req.body = r.data;
//     next();
//   };
// };
// function parseQuery(schema, req, res) {
//   var q = schema.safeParse(req.query);
//   if (!q.success) {
//     res.status(400).json({ Message: "Invalid query", Errors: q.error.issues.map(function (i) { return i.message; }) });
//     return null;
//   }
//   return q.data;
// }

// var noTags = function (v) { return !/[<>]/.test(v); };
// var tagMsg = "Characters < and > are not allowed";
// var shortText = function (min, max) { return z.string().trim().min(min).max(max).refine(noTags, tagMsg); };
// var oidField = z.string().regex(OID_RE, "Invalid id");
// var searchText = z.string().trim().max(50);
// var isoDateTime = z.string()
//   .regex(ISO_DT_RE, "Use ISO date-time with timezone, e.g. 2027-03-15T09:00:00Z")
//   .refine(function (v) { return !isNaN(Date.parse(v)); }, "Invalid date")
//   .transform(function (v) { return new Date(v); });

// var pageFields = {
//   page: z.coerce.number().int().min(1).max(100000).default(1),
//   limit: z.coerce.number().int().min(1).max(50).default(20),
// };
// var expoListQuerySchema = z.object(Object.assign({}, pageFields, {
//   q: searchText.optional(),
//   when: z.enum(["upcoming", "past", "all"]).default("all"),
// }));
// var exhibitorQuerySchema = z.object(Object.assign({}, pageFields, {
//   q: searchText.optional(),
//   category: z.string().trim().max(60).optional(),
// }));
// var sessionQuerySchema = z.object({
//   page: z.coerce.number().int().min(1).max(100000).default(1),
//   limit: z.coerce.number().int().min(1).max(100).default(100),
//   q: searchText.optional(),
//   topic: z.string().trim().max(100).optional(),
//   from: isoDateTime.optional(),                    // sessions that start at or after this time
//   to: isoDateTime.optional(),                      // sessions that start before this time
// });
// var myScheduleQuerySchema = z.object({ expoId: oidField.optional() });
// var notificationQuerySchema = z.object({ hours: z.coerce.number().int().min(1).max(72).default(24) });
// var messageQuerySchema = z.object(Object.assign({}, pageFields, { box: z.enum(["inbox", "sent"]).default("inbox") }));
// var supportQuerySchema = z.object(Object.assign({}, pageFields, { status: z.enum(["open", "in_progress", "resolved"]).optional() }));

// var messageSchema = z.object({
//   toUserId: oidField.nullable().optional(),                        // empty = send to the organizers
//   subject: shortText(2, 150),
//   body: z.string().trim().min(1).max(5000).refine(noTags, tagMsg),
// }).strict();
// var feedbackSchema = z.object({
//   message: z.string().trim().min(3).max(2000).refine(noTags, tagMsg),
//   rating: z.number().int().min(1).max(5).optional(),
// }).strict();
// var supportSchema = z.object({
//   subject: shortText(2, 150),
//   message: z.string().trim().min(3).max(3000).refine(noTags, tagMsg),
// }).strict();

// /* ================= LOADERS AND VIEWS ================= */
// // expo from :expoId, only if an attendee may see it
// async function withExpo(req, res, next) {
//   try {
//     var expo = await expos.findOne({ _id: new ObjectId(req.params.expoId), status: { $in: VISIBLE } });
//     if (!expo) return res.status(404).json({ Message: "Expo not found" });
//     req.expo = expo;
//     next();
//   } catch (error) {
//     return serverError(res, error);
//   }
// }

// // session from :sessionId together with its (visible) expo. Sends 404 and returns null if not found.
// async function loadSession(req, res) {
//   var s = await sessions.findOne({ _id: new ObjectId(req.params.sessionId) });
//   var expo = s ? await expos.findOne({ _id: s.expoId, status: { $in: VISIBLE } }) : null;
//   if (!s || !expo) {
//     res.status(404).json({ Message: "Session not found" });
//     return null;
//   }
//   return { session: s, expo: expo };
// }

// var expoView = function (e) {
//   return { id: e._id, title: e.title, description: e.description, theme: e.theme, location: e.location, startDate: e.startDate, endDate: e.endDate, status: e.status };
// };

// var sessionView = function (s) {
//   var sp = s.speaker || {};
//   return {
//     id: s._id, expoId: s.expoId, title: s.title, description: s.description, topic: s.topic,
//     speaker: { name: sp.name, bio: sp.bio || "", company: sp.company || "" },
//     location: s.location, startTime: s.startTime, endTime: s.endTime, capacity: s.capacity || null,
//   };
// };

// // adds registered / bookmarked / seats left to a list of sessions
// async function decorate(uid, list) {
//   if (!list.length) return [];
//   var ids = list.map(function (s) { return s._id; });
//   var r = await Promise.all([
//     registrations.aggregate([{ $match: { sessionId: { $in: ids } } }, { $group: { _id: "$sessionId", n: { $sum: 1 } } }]).toArray(),
//     registrations.find({ userId: uid, sessionId: { $in: ids } }).project({ sessionId: 1 }).toArray(),
//     bookmarks.find({ userId: uid, sessionId: { $in: ids } }).project({ sessionId: 1 }).toArray(),
//   ]);
//   var counts = {}, mineReg = {}, mineBm = {};
//   r[0].forEach(function (x) { counts[String(x._id)] = x.n; });
//   r[1].forEach(function (x) { mineReg[String(x.sessionId)] = true; });
//   r[2].forEach(function (x) { mineBm[String(x.sessionId)] = true; });
//   return list.map(function (s) {
//     var k = String(s._id);
//     var n = counts[k] || 0;
//     return Object.assign(sessionView(s), {
//       registeredCount: n,
//       seatsLeft: s.capacity ? Math.max(0, s.capacity - n) : null,
//       registered: !!mineReg[k],
//       bookmarked: !!mineBm[k],
//     });
//   });
// }

// // the user ids (as ObjectId) of sessions I registered for or bookmarked, without duplicates
// async function mySessionIds(uid, expoId) {
//   var regFilter = { userId: uid, sessionId: { $ne: null } };
//   var bmFilter = { userId: uid };
//   if (expoId) { regFilter.expoId = expoId; bmFilter.expoId = expoId; }
//   var r = await Promise.all([
//     registrations.find(regFilter).project({ sessionId: 1 }).limit(500).toArray(),
//     bookmarks.find(bmFilter).project({ sessionId: 1 }).limit(500).toArray(),
//   ]);
//   var seen = {}, out = [];
//   r[0].concat(r[1]).forEach(function (d) {
//     var k = String(d.sessionId);
//     if (!seen[k]) { seen[k] = true; out.push(d.sessionId); }
//   });
//   return out;
// }

// /* ================= EXPOS ================= */

// // ---------- List expos (?when=upcoming|past|all&q=text&page=1&limit=20) ----------
// router.get("/expos", async function (req, res) {
//   try {
//     var q = parseQuery(expoListQuerySchema, req, res);
//     if (!q) return;
//     var now = new Date();
//     var filter = { status: { $in: VISIBLE } };
//     if (q.when === "upcoming") filter.endDate = { $gte: now };
//     if (q.when === "past") filter.endDate = { $lt: now };
//     if (q.q) {
//       var rx = containsRx(q.q);
//       filter.$or = [{ title: rx }, { theme: rx }, { location: rx }];
//     }
//     var total = await expos.countDocuments(filter);
//     var list = await expos.find(filter)
//       .sort({ startDate: q.when === "past" ? -1 : 1 })
//       .skip((q.page - 1) * q.limit)
//       .limit(q.limit)
//       .toArray();
//     var ids = list.map(function (e) { return e._id; });
//     var mine = ids.length
//       ? await registrations.find({ userId: me(req), expoId: { $in: ids }, sessionId: null }).project({ expoId: 1 }).toArray()
//       : [];
//     var regSet = {};
//     mine.forEach(function (x) { regSet[String(x.expoId)] = true; });
//     return res.json({
//       Page: q.page, Limit: q.limit, Total: total,
//       Expos: list.map(function (e) { return Object.assign(expoView(e), { registered: !!regSet[String(e._id)] }); }),
//     });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- One expo (details) ----------
// router.get("/expos/:expoId", withExpo, async function (req, res) {
//   try {
//     var e = req.expo;
//     var r = await Promise.all([
//       booths.countDocuments({ expoId: e._id }),
//       booths.countDocuments({ expoId: e._id, exhibitorId: { $ne: null } }),
//       sessions.countDocuments({ expoId: e._id }),
//       registrations.findOne({ userId: me(req), expoId: e._id, sessionId: null }, { projection: { _id: 1 } }),
//     ]);
//     return res.json({
//       Expo: expoView(e),
//       Booths: r[0],
//       Exhibitors: r[1],
//       Sessions: r[2],
//       Registered: !!r[3],
//       RegistrationOpen: expoOpen(e),
//     });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Floor plan: every booth with its position and who is in it ----------
// router.get("/expos/:expoId/floor-plan", withExpo, async function (req, res) {
//   try {
//     var list = await booths.find({ expoId: req.expo._id })
//       .project({ boothNumber: 1, size: 1, x: 1, y: 1, width: 1, height: 1, exhibitorId: 1, companyName: 1, display: 1 })
//       .sort({ boothNumber: 1 })
//       .limit(500)
//       .toArray();
//     return res.json({
//       Expo: { id: req.expo._id, title: req.expo.title },
//       FloorPlan: req.expo.floorPlan,
//       Booths: list.map(function (b) {
//         return {
//           id: b._id, boothNumber: b.boothNumber, size: b.size,
//           x: b.x, y: b.y, width: b.width, height: b.height,
//           status: b.exhibitorId ? "taken" : "available",
//           exhibitor: b.exhibitorId ? { id: b.exhibitorId, companyName: b.companyName } : null,
//           title: (b.display && b.display.title) || null,
//         };
//       }),
//     });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Register for the expo / cancel the registration ----------
// router.post("/expos/:expoId/register", actionLimiter, withExpo, async function (req, res) {
//   try {
//     if (!expoOpen(req.expo)) return res.status(409).json({ Message: "Registration is closed for this expo" });
//     await registrations.insertOne({ userId: me(req), expoId: req.expo._id, sessionId: null, createdAt: new Date() });
//     return res.status(201).json({ Message: "Registered for the expo" });
//   } catch (error) {
//     if (error && error.code === 11000) return res.status(409).json({ Message: "You are already registered for this expo" });
//     return serverError(res, error);
//   }
// });

// router.delete("/expos/:expoId/register", actionLimiter, withExpo, async function (req, res) {
//   try {
//     var uid = me(req);
//     var del = await registrations.deleteOne({ userId: uid, expoId: req.expo._id, sessionId: null });
//     if (del.deletedCount !== 1) return res.status(404).json({ Message: "You are not registered for this expo" });
//     await registrations.deleteMany({ userId: uid, expoId: req.expo._id, sessionId: { $ne: null } });   // session seats go back too
//     return res.json({ Message: "Registration cancelled" });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= EXHIBITORS (search, profile, booth) ================= */

// // ---------- Search and filter the exhibitors of an expo (?q=text&category=name) ----------
// router.get("/expos/:expoId/exhibitors", withExpo, async function (req, res) {
//   try {
//     var q = parseQuery(exhibitorQuerySchema, req, res);
//     if (!q) return;
//     var and = [];
//     if (q.category) and.push({ "profile.category": exactRx(q.category) });
//     if (q.q) {
//       var rx = containsRx(q.q);
//       and.push({
//         $or: [
//           { companyName: rx }, { "profile.companyName": rx }, { "profile.description": rx }, { "profile.category": rx },
//           { "display.title": rx }, { "prods.name": rx }, { "prods.category": rx }, { "prods.description": rx },
//         ],
//       });
//     }
//     var pipeline = [
//       { $match: { expoId: req.expo._id, exhibitorId: { $ne: null } } },
//       { $lookup: { from: "exhibitor_profiles", localField: "exhibitorId", foreignField: "userId", as: "profile" } },
//       { $unwind: { path: "$profile", preserveNullAndEmptyArrays: true } },
//       { $lookup: { from: "exhibitor_products", localField: "exhibitorId", foreignField: "userId", as: "prods" } },
//     ];
//     if (and.length) pipeline.push({ $match: { $and: and } });
//     pipeline.push({ $sort: { companyName: 1 } });
//     pipeline.push({
//       $facet: {
//         total: [{ $count: "n" }],
//         items: [
//           { $skip: (q.page - 1) * q.limit },
//           { $limit: q.limit },
//           {
//             $project: {
//               boothId: "$_id", boothNumber: 1, x: 1, y: 1, width: 1, height: 1, exhibitorId: 1,
//               companyName: { $ifNull: ["$profile.companyName", "$companyName"] },
//               category: "$profile.category",
//               description: { $substrCP: [{ $ifNull: ["$profile.description", ""] }, 0, 200] },
//               logoUrl: "$profile.logoUrl",
//               boothTitle: "$display.title",
//               products: { $slice: [{ $map: { input: "$prods", as: "p", in: { name: "$$p.name", type: "$$p.type" } } }, 5] },
//             },
//           },
//         ],
//       },
//     });
//     var r = await booths.aggregate(pipeline).toArray();
//     var total = r[0] && r[0].total[0] ? r[0].total[0].n : 0;
//     return res.json({ Page: q.page, Limit: q.limit, Total: total, Exhibitors: r[0] ? r[0].items : [] });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Categories to use as a filter ----------
// router.get("/expos/:expoId/categories", withExpo, async function (req, res) {
//   try {
//     var list = await booths.aggregate([
//       { $match: { expoId: req.expo._id, exhibitorId: { $ne: null } } },
//       { $lookup: { from: "exhibitor_profiles", localField: "exhibitorId", foreignField: "userId", as: "profile" } },
//       { $unwind: "$profile" },
//       { $match: { "profile.category": { $exists: true, $ne: "" } } },
//       { $group: { _id: "$profile.category", exhibitors: { $sum: 1 } } },
//       { $sort: { _id: 1 } },
//       { $limit: 100 },
//     ]).toArray();
//     return res.json({ Categories: list.map(function (c) { return { name: c._id, exhibitors: c.exhibitors }; }) });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Public profile of one exhibitor (only if it has a booth in a visible expo) ----------
// router.get("/exhibitors/:exhibitorId", async function (req, res) {
//   try {
//     var exId = new ObjectId(req.params.exhibitorId);
//     var user = await users.findOne({ _id: exId, role: "Exhibitor", status: "active" }, { projection: { _id: 1 } });
//     if (!user) return res.status(404).json({ Message: "Exhibitor not found" });

//     var myBooths = await booths.aggregate([
//       { $match: { exhibitorId: exId } },
//       { $lookup: { from: "expos", localField: "expoId", foreignField: "_id", as: "expo" } },
//       { $unwind: "$expo" },
//       { $match: { "expo.status": { $in: VISIBLE } } },
//       { $limit: 20 },
//       { $project: { boothNumber: 1, x: 1, y: 1, width: 1, height: 1, display: 1, expoId: 1, companyName: 1, expoTitle: "$expo.title" } },
//     ]).toArray();
//     if (!myBooths.length) return res.status(404).json({ Message: "Exhibitor not found" });

//     var r = await Promise.all([
//       profiles.findOne({ userId: exId }),
//       products.find({ userId: exId }).sort({ createdAt: -1 }).limit(50).toArray(),
//       staff.find({ userId: exId }).project({ name: 1, position: 1 }).limit(20).toArray(),
//     ]);
//     var p = r[0] || {};
//     return res.json({
//       Exhibitor: {
//         id: exId,
//         companyName: p.companyName || myBooths[0].companyName,
//         description: p.description || "", category: p.category || "", website: p.website || "", logoUrl: p.logoUrl || "",
//         contactEmail: p.contactEmail || "", contactPhone: p.contactPhone || "", address: p.address || "",
//       },
//       Booths: myBooths.map(function (b) {
//         return {
//           id: b._id, expoId: b.expoId, expoTitle: b.expoTitle, boothNumber: b.boothNumber,
//           location: { x: b.x, y: b.y, width: b.width, height: b.height }, display: b.display || {},
//         };
//       }),
//       Products: r[1].map(function (x) { return { id: x._id, name: x.name, type: x.type, description: x.description, category: x.category, price: x.price }; }),
//       Staff: r[2].map(function (x) { return { name: x.name, position: x.position }; }),   // no staff phone or email here
//     });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- One booth (opening it is counted as a booth visit for the organizer's traffic report) ----------
// router.get("/booths/:boothId", async function (req, res) {
//   try {
//     var uid = me(req);
//     var boothId = new ObjectId(req.params.boothId);
//     var booth = await booths.findOne({ _id: boothId });
//     var expo = booth && booth.exhibitorId ? await expos.findOne({ _id: booth.expoId, status: { $in: VISIBLE } }) : null;
//     if (!booth || !booth.exhibitorId || !expo) return res.status(404).json({ Message: "Booth not found" });

//     try {                                                  // a counting problem must never break the page
//       var since = new Date(Date.now() - VISIT_GAP_MIN * 60 * 1000);
//       var recent = await boothVisits.findOne({ userId: uid, boothId: boothId, createdAt: { $gt: since } }, { projection: { _id: 1 } });
//       if (!recent) await boothVisits.insertOne({ userId: uid, expoId: booth.expoId, boothId: boothId, createdAt: new Date() });
//     } catch (e) {
//       console.error("Booth visit not saved:", e);
//     }

//     var r = await Promise.all([
//       profiles.findOne({ userId: booth.exhibitorId }),
//       products.find({ userId: booth.exhibitorId }).sort({ createdAt: -1 }).limit(20).toArray(),
//       staff.find({ userId: booth.exhibitorId, $or: [{ boothId: boothId }, { boothId: null }] }).project({ name: 1, position: 1 }).limit(20).toArray(),
//     ]);
//     var p = r[0] || {};
//     return res.json({
//       Booth: {
//         id: booth._id, boothNumber: booth.boothNumber, size: booth.size,
//         location: { x: booth.x, y: booth.y, width: booth.width, height: booth.height },
//         display: booth.display || {},
//       },
//       Expo: { id: expo._id, title: expo.title },
//       Exhibitor: {
//         id: booth.exhibitorId, companyName: p.companyName || booth.companyName,
//         category: p.category || "", logoUrl: p.logoUrl || "", website: p.website || "",
//       },
//       Products: r[1].map(function (x) { return { id: x._id, name: x.name, type: x.type, description: x.description, price: x.price }; }),
//       Staff: r[2].map(function (x) { return { name: x.name, position: x.position }; }),
//     });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= SCHEDULE (sessions) ================= */

// // ---------- Schedule of an expo (?from=&to=&topic=&q=) ----------
// router.get("/expos/:expoId/sessions", withExpo, async function (req, res) {
//   try {
//     var q = parseQuery(sessionQuerySchema, req, res);
//     if (!q) return;
//     var filter = { expoId: req.expo._id };
//     if (q.from || q.to) {
//       filter.startTime = {};
//       if (q.from) filter.startTime.$gte = q.from;
//       if (q.to) filter.startTime.$lt = q.to;
//     }
//     if (q.topic) filter.topic = exactRx(q.topic);
//     if (q.q) {
//       var rx = containsRx(q.q);
//       filter.$or = [{ title: rx }, { topic: rx }, { "speaker.name": rx }];
//     }
//     var total = await sessions.countDocuments(filter);
//     var list = await sessions.find(filter)
//       .sort({ startTime: 1 })
//       .skip((q.page - 1) * q.limit)
//       .limit(q.limit)
//       .toArray();
//     return res.json({ Page: q.page, Limit: q.limit, Total: total, Sessions: await decorate(me(req), list) });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- One session ----------
// router.get("/sessions/:sessionId", async function (req, res) {
//   try {
//     var ctx = await loadSession(req, res);
//     if (!ctx) return;
//     var list = await decorate(me(req), [ctx.session]);
//     return res.json({ Session: list[0], RegistrationOpen: expoOpen(ctx.expo) });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Register for a session (this also registers you for its expo) ----------
// router.post("/sessions/:sessionId/register", actionLimiter, async function (req, res) {
//   try {
//     var ctx = await loadSession(req, res);
//     if (!ctx) return;
//     var s = ctx.session;
//     var uid = me(req);
//     if (!expoOpen(ctx.expo)) return res.status(409).json({ Message: "Registration is closed for this expo" });
//     if (s.endTime <= new Date()) return res.status(409).json({ Message: "This session has already ended" });

//     // the expo registration comes with the first session (ignore it if it already exists)
//     try {
//       await registrations.updateOne(
//         { userId: uid, expoId: s.expoId, sessionId: null },
//         { $setOnInsert: { createdAt: new Date() } },
//         { upsert: true }
//       );
//     } catch (e) {
//       if (!(e && e.code === 11000)) throw e;
//     }

//     var ins = await registrations.insertOne({ userId: uid, expoId: s.expoId, sessionId: s._id, createdAt: new Date() });

//     // seats: my position in the line must be inside the capacity, otherwise I give the seat back
//     if (s.capacity) {
//       var position = await registrations.countDocuments({ sessionId: s._id, _id: { $lte: ins.insertedId } });
//       if (position > s.capacity) {
//         await registrations.deleteOne({ _id: ins.insertedId });
//         return res.status(409).json({ Message: "This session is full" });
//       }
//     }

//     // soft warning when another registered session overlaps in time
//     var out = { Message: "Registered for the session" };
//     var others = await registrations.find({ userId: uid, expoId: s.expoId, sessionId: { $nin: [null, s._id] } }).project({ sessionId: 1 }).limit(200).toArray();
//     if (others.length) {
//       var clash = await sessions.findOne(
//         { _id: { $in: others.map(function (o) { return o.sessionId; }) }, startTime: { $lt: s.endTime }, endTime: { $gt: s.startTime } },
//         { projection: { title: 1 } }
//       );
//       if (clash) out.Warning = "This overlaps in time with \"" + clash.title + "\"";
//     }
//     return res.status(201).json(out);
//   } catch (error) {
//     if (error && error.code === 11000) return res.status(409).json({ Message: "You are already registered for this session" });
//     return serverError(res, error);
//   }
// });

// router.delete("/sessions/:sessionId/register", actionLimiter, async function (req, res) {
//   try {
//     var del = await registrations.deleteOne({ userId: me(req), sessionId: new ObjectId(req.params.sessionId) });
//     if (del.deletedCount !== 1) return res.status(404).json({ Message: "You are not registered for this session" });
//     return res.json({ Message: "Registration cancelled" });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Bookmark / remove bookmark ----------
// router.post("/sessions/:sessionId/bookmark", actionLimiter, async function (req, res) {
//   try {
//     var ctx = await loadSession(req, res);
//     if (!ctx) return;
//     await bookmarks.insertOne({ userId: me(req), expoId: ctx.session.expoId, sessionId: ctx.session._id, createdAt: new Date() });
//     return res.status(201).json({ Message: "Bookmarked" });
//   } catch (error) {
//     if (error && error.code === 11000) return res.status(409).json({ Message: "Already bookmarked" });
//     return serverError(res, error);
//   }
// });

// router.delete("/sessions/:sessionId/bookmark", actionLimiter, async function (req, res) {
//   try {
//     var del = await bookmarks.deleteOne({ userId: me(req), sessionId: new ObjectId(req.params.sessionId) });
//     if (del.deletedCount !== 1) return res.status(404).json({ Message: "Bookmark not found" });
//     return res.json({ Message: "Bookmark removed" });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= MY REGISTRATIONS, MY SCHEDULE, NOTIFICATIONS ================= */

// // ---------- Expos I registered for ----------
// router.get("/my/registrations", async function (req, res) {
//   try {
//     var list = await registrations.aggregate([
//       { $match: { userId: me(req), sessionId: null } },
//       { $sort: { createdAt: -1 } },
//       { $limit: 100 },
//       { $lookup: { from: "expos", localField: "expoId", foreignField: "_id", as: "expo" } },
//       { $unwind: "$expo" },
//       { $match: { "expo.status": { $in: VISIBLE } } },
//       { $project: { registeredAt: "$createdAt", expoId: 1, title: "$expo.title", location: "$expo.location", startDate: "$expo.startDate", endDate: "$expo.endDate" } },
//     ]).toArray();
//     return res.json({ Expos: list });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- My schedule: sessions I registered for or bookmarked (?expoId=) ----------
// router.get("/my/schedule", async function (req, res) {
//   try {
//     var q = parseQuery(myScheduleQuerySchema, req, res);
//     if (!q) return;
//     var uid = me(req);
//     var ids = await mySessionIds(uid, q.expoId ? new ObjectId(q.expoId) : null);
//     if (!ids.length) return res.json({ Sessions: [] });
//     var list = await sessions.find({ _id: { $in: ids } }).sort({ startTime: 1 }).limit(500).toArray();
//     return res.json({ Sessions: await decorate(uid, list) });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// // ---------- Notifications (call it every minute or so): reminders, schedule changes, unread messages ----------
// router.get("/notifications", async function (req, res) {
//   try {
//     var q = parseQuery(notificationQuerySchema, req, res);
//     if (!q) return;
//     var uid = me(req);
//     var now = new Date();
//     var until = new Date(now.getTime() + q.hours * 60 * 60 * 1000);
//     var recent = new Date(now.getTime() - 48 * 60 * 60 * 1000);
//     var ids = await mySessionIds(uid, null);

//     var r = await Promise.all([
//       ids.length ? sessions.find({ _id: { $in: ids }, startTime: { $gte: now, $lte: until } }).sort({ startTime: 1 }).limit(50).toArray() : [],
//       ids.length
//         ? sessions.find({ _id: { $in: ids }, endTime: { $gt: now }, updatedAt: { $gte: recent }, $expr: { $gt: ["$updatedAt", "$createdAt"] } }).limit(50).toArray()
//         : [],
//       messages.countDocuments({ toUserId: uid, readAt: null }),
//     ]);
//     return res.json({
//       Reminders: r[0].map(function (s) {
//         return { type: "reminder", sessionId: s._id, title: s.title, location: s.location, startTime: s.startTime, minutesLeft: Math.max(0, Math.round((s.startTime - now) / 60000)) };
//       }),
//       ScheduleChanges: r[1].map(function (s) {
//         return { type: "schedule_changed", sessionId: s._id, title: s.title, location: s.location, startTime: s.startTime, endTime: s.endTime, updatedAt: s.updatedAt };
//       }),
//       UnreadMessages: r[2],
//       GeneratedAt: now,
//     });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// /* ================= MESSAGES (to organizers or exhibitors) ================= */

// // An attendee may message: the organizers (no toUserId), an exhibitor who has a booth in a published expo,
// // or an exhibitor who already wrote to me (a reply).
// async function canMessageExhibitor(uid, toId) {
//   var target = await users.findOne({ _id: toId, role: "Exhibitor", status: "active" }, { projection: { _id: 1 } });
//   if (!target) return false;
//   var wrote = await messages.findOne({ fromUserId: toId, toUserId: uid }, { projection: { _id: 1 } });
//   if (wrote) return true;
//   var expoIds = await booths.distinct("expoId", { exhibitorId: toId });
//   if (!expoIds.length) return false;
//   var open = await expos.findOne({ _id: { $in: expoIds }, status: "published" }, { projection: { _id: 1 } });
//   return !!open;
// }

// router.post("/messages", messageLimiter, validate(messageSchema), async function (req, res) {
//   try {
//     var uid = me(req);
//     var to = req.body.toUserId ? new ObjectId(req.body.toUserId) : null;
//     if (to && !(await canMessageExhibitor(uid, to))) {
//       return res.status(403).json({ Message: "You can only message the organizers or exhibitors of a published expo" });
//     }
//     var r = await messages.insertOne({
//       fromUserId: uid,
//       fromRole: "Attendee",
//       toUserId: to,
//       subject: req.body.subject,
//       body: req.body.body,
//       createdAt: new Date(),
//       readAt: null,
//     });
//     return res.status(201).json({ Message: "Message sent", MessageId: r.insertedId });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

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

// /* ================= FEEDBACK AND SUPPORT ================= */

// router.post("/feedback", formLimiter, validate(feedbackSchema), async function (req, res) {
//   try {
//     await feedback.insertOne({
//       userId: me(req),
//       role: "Attendee",
//       message: req.body.message,
//       rating: req.body.rating === undefined ? null : req.body.rating,
//       createdAt: new Date(),
//     });
//     return res.status(201).json({ Message: "Thank you for your feedback" });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// router.post("/support-requests", formLimiter, validate(supportSchema), async function (req, res) {
//   try {
//     var uid = me(req);
//     var open = await supportRequests.countDocuments({ userId: uid, status: { $in: ["open", "in_progress"] } });
//     if (open >= MAX_OPEN_SUPPORT) return res.status(409).json({ Message: "You already have " + open + " open support requests" });
//     var now = new Date();
//     var doc = { userId: uid, subject: req.body.subject, message: req.body.message, status: "open", createdAt: now, updatedAt: now };
//     var r = await supportRequests.insertOne(doc);
//     return res.status(201).json({ Message: "Support request created", SupportId: r.insertedId, Status: "open" });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// router.get("/support-requests", async function (req, res) {
//   try {
//     var q = parseQuery(supportQuerySchema, req, res);
//     if (!q) return;
//     var filter = { userId: me(req) };
//     if (q.status) filter.status = q.status;
//     var total = await supportRequests.countDocuments(filter);
//     var list = await supportRequests.find(filter)
//       .sort({ createdAt: -1 })
//       .skip((q.page - 1) * q.limit)
//       .limit(q.limit)
//       .project({ subject: 1, message: 1, status: 1, createdAt: 1, updatedAt: 1 })
//       .toArray();
//     return res.json({ Page: q.page, Limit: q.limit, Total: total, Requests: list });
//   } catch (error) {
//     return serverError(res, error);
//   }
// });

// module.exports = router;