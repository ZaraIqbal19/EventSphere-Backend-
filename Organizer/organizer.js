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
var crypto = require("crypto");
var multer = require("multer");
var cloudinary = require("cloudinary").v2;
require("dotenv").config();
cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET
});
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
var ticketBookings = db.collection("ticket_bookings");
var floors = db.collection("floors");
var booths = db.collection("booths");
var expoBoothAllocations = db.collection("expo_booth_allocations");
var sessions = db.collection("expo_sessions");
var registrations = db.collection("registrations");
var bookmarks = db.collection("bookmarks");
var boothVisits = db.collection("booth_visits");
var messages = db.collection("messages");
var feedback = db.collection("feedback");
var supportRequests = db.collection("support_requests");
var expoApps = db.collection("expo_applications");
var refreshTokens = db.collection("refresh_tokens");   // used by block / delete user (moved from auth.js)
var otps = db.collection("otps");             

var upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 5 * 1024 * 1024
  },
  fileFilter: function (req, file, cb) {
    var allowedTypes = ["image/jpeg", "image/png", "image/webp"];

    if (!allowedTypes.includes(file.mimetype)) {
      return cb(new Error("Only JPG, PNG and WEBP images are allowed"));
    }

    cb(null, true);
  }
});

// Handle Multer errors
function uploadExpoImage(req, res, next) {
  upload.single("image")(req, res, function (error) {
    if (error) {
      return res.status(400).json({
        Message: error.message
      });
    }

    console.log("BODY:", req.body);
    console.log("FILE:", req.file);

    next();
  });
}

function normalizeExpoMultipart(req, res, next) {
  if (!req.is || !req.is("multipart/form-data")) return next();

  var numericFields = [
    "ticketPrice", "ticketCapacity", "standardTicketPrice",
    "standardTicketCapacity", "vipTicketPrice", "vipTicketCapacity",
    "premiumTicketPrice", "premiumTicketCapacity"
  ];
  numericFields.forEach(function (field) {
    if (req.body[field] !== undefined && req.body[field] !== "") {
      req.body[field] = Number(req.body[field]);
    }
  });

  if (typeof req.body.ticketTypes === "string") {
    try {
      req.body.ticketTypes = JSON.parse(req.body.ticketTypes);
      req.body.ticketTypes = req.body.ticketTypes.map(function (ticket) {
        ticket.price = Number(ticket.price);
        ticket.capacity = Number(ticket.capacity);
        if (typeof ticket.available === "string") {
          ticket.available = ticket.available === "true";
        }
        return ticket;
      });
    } catch (error) {
      return res.status(400).json({ Message: "Invalid ticketTypes payload" });
    }
  }

  next();
}

// Upload image to Cloudinary
function uploadToCloudinary(file) {
  return new Promise(function (resolve, reject) {
    var uploadStream = cloudinary.uploader.upload_stream(
      {
        folder: "eventsphere/expos",
        resource_type: "image"
      },
      function (error, result) {
        if (error) return reject(error);
        resolve(result);
      }
    );

    uploadStream.end(file.buffer);
  });
}

var ready = (async function () {
  await mongoserver.connect();
  await expos.createIndex({ status: 1, startDate: -1 });
  await booths.createIndex({ expoId: 1, boothNumber: 1 }, { unique: true });   // no duplicate booth number in one expo
  await booths.createIndex({ exhibitorId: 1 });
  await expoBoothAllocations.createIndex({ expoId: 1, boothId: 1 }, { unique: true });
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
["id", "userId", "boothId", "sessionId", "exhibitorId", "requestId", "messageId", "supportId", "applicationId", "docId"].forEach(function (name) {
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


// copy of an object without undefined values (so a put never writes "undefined")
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

var ticketTypeSchema = z.object({
  id: z.enum(["general-admission", "standard", "vip", "premium"]),
  name: shortText(1, 60),
  price: z.number().min(0).max(10000000),
  capacity: z.number().int().min(1).max(100000),
  available: z.boolean().optional()
}).strict();
var ticketTypesSchema = z.array(ticketTypeSchema).min(1).max(4).refine(function (types) {
  return new Set(types.map(function (ticket) { return ticket.id; })).size === types.length;
}, "Ticket type IDs must be unique");
var ticketFields = {
  ticketPrice: z.number().min(0).max(10000000).optional(),
  ticketCapacity: z.number().int().min(1).max(100000).optional(),
  standardTicketPrice: z.number().min(0).max(10000000).optional(),
  standardTicketCapacity: z.number().int().min(1).max(100000).optional(),
  vipTicketPrice: z.number().min(0).max(10000000).optional(),
  vipTicketCapacity: z.number().int().min(1).max(100000).optional(),
  premiumTicketPrice: z.number().min(0).max(10000000).optional(),
  premiumTicketCapacity: z.number().int().min(1).max(100000).optional(),
  ticketTypes: ticketTypesSchema.optional(),
  currency: z.literal("PKR").optional()
};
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

var createExpoSchema = expoBase.extend(ticketFields)
  .partial({ description: true, theme: true, floorPlan: true })      // everything else is required
  .strict()
  .refine(datesOk, datesMsg);

var updateExpoSchema = expoBase
  .extend({ status: z.enum(EXPO_STATUSES) })
  .extend(ticketFields)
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



router.post(
  "/create-expos",
  uploadExpoImage,
  normalizeExpoMultipart,
  validate(createExpoSchema),
  async function (req, res) {
    var uploadedImage = null;

    try {
      var input = req.body;
      var now = new Date();

      // Validate Organizer ID
      if (!req.user || !ObjectId.isValid(req.user.id)) {
        return res.status(401).json({
          Message: "Unauthorized or invalid organizer"
        });
      }

      // Upload image to Cloudinary
      if (req.file) {
        uploadedImage = await uploadToCloudinary(req.file);
      }

      var configuredTickets = input.ticketTypes || [
        { id: "general-admission", name: "General", price: input.ticketPrice ?? 1000, capacity: input.ticketCapacity ?? 5000, available: true },
        { id: "standard", name: "Standard", price: input.standardTicketPrice ?? 2000, capacity: input.standardTicketCapacity ?? 2500, available: true },
        { id: "vip", name: "VIP", price: input.vipTicketPrice ?? 5000, capacity: input.vipTicketCapacity ?? 500, available: true },
        { id: "premium", name: "Premium", price: input.premiumTicketPrice ?? 8000, capacity: input.premiumTicketCapacity ?? 250, available: true }
      ];
      var ticketById = {};
      configuredTickets.forEach(function (ticket) {
        ticketById[ticket.id] = ticket;
      });

      // Prepare Expo Document
      var doc = {
        title: input.title.trim(),
        description: input.description || "",
        theme: input.theme || "",
        location: input.location.trim(),
        startDate: new Date(input.startDate),
        endDate: new Date(input.endDate),
        status: "draft",
        ticketTypes: configuredTickets.map(function (ticket) {
          return Object.assign({}, ticket, { sold: 0 });
        }),
        currency: "PKR",
        ticketPrice: input.ticketPrice ?? (ticketById["general-admission"] || {}).price ?? 1000,
        ticketCapacity: input.ticketCapacity ?? (ticketById["general-admission"] || {}).capacity ?? 5000,
        standardTicketPrice: input.standardTicketPrice ?? (ticketById.standard || {}).price ?? 2000,
        standardTicketCapacity: input.standardTicketCapacity ?? (ticketById.standard || {}).capacity ?? 2500,
        vipTicketPrice: input.vipTicketPrice ?? (ticketById.vip || {}).price ?? 5000,
        vipTicketCapacity: input.vipTicketCapacity ?? (ticketById.vip || {}).capacity ?? 500,
        premiumTicketPrice: input.premiumTicketPrice ?? (ticketById.premium || {}).price ?? 8000,
        premiumTicketCapacity: input.premiumTicketCapacity ?? (ticketById.premium || {}).capacity ?? 250,
        createdBy: new ObjectId(req.user.id),
        createdAt: now,
        updatedAt: now
      };

      // Save image details if uploaded
      if (uploadedImage) {
        doc.image = {
          url: uploadedImage.secure_url,
          publicId: uploadedImage.public_id
        };
      }

      // Save Expo in Database
      var result = await expos.insertOne(doc);
      doc._id = result.insertedId;

      return res.status(201).json({
        Message: "Expo created successfully",
        Expo: doc
      });

    } catch (error) {
      // Delete uploaded image if Expo creation fails
      if (uploadedImage) {
        try {
          await cloudinary.uploader.destroy(uploadedImage.public_id);
        } catch (deleteError) {
          console.error("Cloudinary cleanup error:", deleteError);
        }
      }

      return serverError(res, error);
    }
  }
);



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

// Fetch Draft APIs
router.get("/draft-expos", async function (req, res) {
  try {
    var list = await expos.find({ status: "draft" })
      .sort({ createdAt: -1 })
      .toArray();

    return res.status(200).json({
      Message: "Draft expos fetched successfully",
      Total: list.length,
      Expos: list
    });

  } catch (error) {
    return serverError(res, error);
  }
});

// Purpose  : Returns one expo with booth, assigned-booth and session counts.
router.get("/expo/:id", withExpo, async function (req, res) {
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

// Purpose  : Edits expo fields; checks existing sessions and booths still fit the new dates / floor plan.

router.put(
  "/update-expo/:id",
  uploadExpoImage,
  normalizeExpoMultipart,

  // Validate request body
  function (req, res, next) {
    if (req.file && (!req.body || Object.keys(req.body).length === 0)) {
      req.body = {};
      return next();
    }

    return validate(updateExpoSchema)(req, res, next);
  },

  withExpo,

  async function (req, res) {
    var uploadedImage = null;

    try {
      var cur = req.expo;
      var d = defined(req.body || {});

      // Check if any field or image is provided
      if (Object.keys(d).length === 0 && !req.file) {
        return res.status(400).json({
          Message: "At least one field or image is required"
        });
      }

      // Prepare updated dates
      var start = d.startDate
        ? new Date(d.startDate)
        : new Date(cur.startDate);

      var end = d.endDate
        ? new Date(d.endDate)
        : new Date(cur.endDate);

      // Validate Expo dates
      if (end <= start) {
        return res.status(400).json({
          Message: "endDate must be after startDate"
        });
      }

      // Check existing sessions
      if (d.startDate || d.endDate) {
        var outside = await sessions.countDocuments({
          expoId: cur._id,
          $or: [
            { startTime: { $lt: start } },
            { endTime: { $gt: end } }
          ]
        });

        if (outside > 0) {
          return res.status(409).json({
            Message: outside + " session(s) fall outside the new dates. Move them first."
          });
        }
      }

      // Prepare update fields
      var set = Object.assign({}, d, {
        updatedAt: new Date(),
        updatedBy: new ObjectId(req.user.id)
      });
      var updateFilter = { _id: cur._id };
      if (d.ticketTypes) {
        var existingTypes = Array.isArray(cur.ticketTypes) ? cur.ticketTypes : [];
        var nextTypeIds = new Set(d.ticketTypes.map(function (ticket) { return ticket.id; }));
        if (existingTypes.some(function (ticket) {
          return Number(ticket.sold || 0) > 0 && !nextTypeIds.has(ticket.id);
        })) {
          return res.status(409).json({ Message: "Ticket categories with sold tickets cannot be removed." });
        }
        var existingById = new Map(existingTypes.map(function (ticket) { return [ticket.id, ticket]; }));
        set.ticketTypes = d.ticketTypes.map(function (ticket) {
          var sold = Number((existingById.get(ticket.id) || {}).sold || 0);
          if (ticket.capacity < sold) return null;
          return Object.assign({}, ticket, { sold: sold });
        });
        if (set.ticketTypes.some(function (ticket) { return ticket === null; })) {
          return res.status(409).json({ Message: "Ticket capacity cannot be lower than the number of tickets already sold." });
        }
        set.currency = "PKR";
        var byId = new Map(set.ticketTypes.map(function (ticket) { return [ticket.id, ticket]; }));
        set.ticketPrice = d.ticketPrice ?? (byId.get("general-admission") || {}).price;
        set.ticketCapacity = d.ticketCapacity ?? (byId.get("general-admission") || {}).capacity;
        set.standardTicketPrice = d.standardTicketPrice ?? (byId.get("standard") || {}).price;
        set.standardTicketCapacity = d.standardTicketCapacity ?? (byId.get("standard") || {}).capacity;
        set.vipTicketPrice = d.vipTicketPrice ?? (byId.get("vip") || {}).price;
        set.vipTicketCapacity = d.vipTicketCapacity ?? (byId.get("vip") || {}).capacity;
        set.premiumTicketPrice = d.premiumTicketPrice ?? (byId.get("premium") || {}).price;
        set.premiumTicketCapacity = d.premiumTicketCapacity ?? (byId.get("premium") || {}).capacity;
        updateFilter.ticketTypes = Array.isArray(cur.ticketTypes)
          ? cur.ticketTypes
          : (cur.ticketTypes === undefined ? { $exists: false } : cur.ticketTypes);
      }

      // Upload new image
      if (req.file) {
        uploadedImage = await uploadToCloudinary(req.file);

        set.image = {
          url: uploadedImage.secure_url,
          publicId: uploadedImage.public_id
        };
      }

      // Update Expo in database
      var updated = unwrap(
        await expos.findOneAndUpdate(
          updateFilter,
          { $set: set },
          { returnDocument: "after" }
        )
      );
      if (!updated) {
        if (uploadedImage) await cloudinary.uploader.destroy(uploadedImage.public_id);
        return res.status(409).json({ Message: "Ticket inventory changed while saving. Refresh and try again." });
      }

      // Delete old image after successful update
      if (uploadedImage && cur.image && cur.image.publicId) {
        try {
          await cloudinary.uploader.destroy(cur.image.publicId);
        } catch (deleteError) {
          console.error("Old image deletion error:", deleteError);
        }
      }

      return res.json({
        Message: "Expo updated successfully",
        Expo: updated
      });

    } catch (error) {

      // Cleanup newly uploaded image if update fails
      if (uploadedImage) {
        try {
          await cloudinary.uploader.destroy(uploadedImage.public_id);
        } catch (deleteError) {
          console.error("Image cleanup error:", deleteError);
        }
      }

      return serverError(res, error);
    }
  }
);

// Published Expo
router.put("/publish-expo/:id", async function (req, res) {
  try {
    var expoId = req.params.id;

    if (!ObjectId.isValid(expoId)) {
      return res.status(400).json({
        Message: "Invalid Expo ID"
      });
    }

    var result = await expos.updateOne(
      {
        _id: new ObjectId(expoId),
        status: "draft"
      },
      {
        $set: {
          status: "published",
          publishedAt: new Date(),
          updatedAt: new Date()
        }
      }
    );

    if (result.matchedCount === 0) {
      return res.status(404).json({
        Message: "Draft expo not found or already published"
      });
    }

    return res.status(200).json({
      Message: "Expo published successfully"
    });

  } catch (error) {
    return serverError(res, error);
  }
});

// Fetch Published APIs
router.get("/published-expos", async function (req, res) {
  try {
    var list = await expos.find({ status: "published" })
      .sort({ publishedAt: -1 })
      .toArray();

    return res.status(200).json({
      Message: "Published expos fetched successfully",
      Total: list.length,
      Expos: list
    });

  } catch (error) {
    return serverError(res, error);
  }
});

// Purpose  : Archives the expo (status 'cancelled') if it has data, otherwise deletes it with its booths and sessions.
router.delete("/delete-expo/:id", withExpo, async function (req, res) {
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
// FLOOR MANAGEMENT APIs
// ==========================================

router.post("/create-floor", async function (req, res) {
  try {
    var input = req.body;
    var now = new Date();

    // Validate Floor Name
    if (!input.floorName || input.floorName.trim().length < 2) {
      return res.status(400).json({
        Message: "Floor name is required and must contain at least 2 characters"
      });
    }

    if (input.floorName.trim().length > 100) {
      return res.status(400).json({
        Message: "Floor name cannot exceed 100 characters"
      });
    }

    // Validate Organizer ID
    if (!req.user || !ObjectId.isValid(req.user.id)) {
      return res.status(401).json({
        Message: "Unauthorized or invalid organizer"
      });
    }

    // Prepare Floor Document
    var doc = {
      floorName: input.floorName.trim(),

      description: input.description || "",

      maxBooths: 30,

      boothCount: 0,

      createdBy: new ObjectId(req.user.id),

      createdAt: now,

      updatedAt: now
    };

    // Save Floor
    var result = await floors.insertOne(doc);

    doc._id = result.insertedId;

    return res.status(201).json({
      Message: "Floor created successfully",
      Floor: doc
    });

  } catch (error) {
    return serverError(res, error);
  }
});

router.get("/get-floors", async function (req, res) {
  try {

    // Validate Organizer ID
    if (!req.user || !ObjectId.isValid(req.user.id)) {
      return res.status(401).json({
        Message: "Unauthorized or invalid organizer"
      });
    }

    // Fetch Organizer Floors
    var result = await floors.find({
      createdBy: new ObjectId(req.user.id)
    }).sort({ createdAt: -1 }).toArray();

    return res.json({
      Message: "Floors fetched successfully",
      Total: result.length,
      Floors: result
    });

  } catch (error) {
    console.log("GET FLOORS ERROR:", error);
    return serverError(res, error);
  }
});

router.get("/get-floor/:id", async function (req, res) {
  try {

    // Validate Organizer ID
    if (!req.user || !ObjectId.isValid(req.user.id)) {
      return res.status(401).json({
        Message: "Unauthorized or invalid organizer"
      });
    }

    // Validate Floor ID
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({
        Message: "Invalid floor ID"
      });
    }

    // Fetch Specific Floor
    var floor = await floors.findOne({
      _id: new ObjectId(req.params.id),
      createdBy: new ObjectId(req.user.id)
    });

    // Check Floor Exists
    if (!floor) {
      return res.status(404).json({
        Message: "Floor not found"
      });
    }

    return res.json({
      Message: "Floor fetched successfully",
      Floor: floor
    });

  } catch (error) {
    console.log("GET SINGLE FLOOR ERROR:", error);
    return serverError(res, error);
  }
});

router.put("/update-floor/:id", async function (req, res) {
  try {
    var input = req.body;

    // Validate Organizer ID
    if (!req.user || !ObjectId.isValid(req.user.id)) {
      return res.status(401).json({
        Message: "Unauthorized or invalid organizer"
      });
    }

    // Validate Floor ID
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({
        Message: "Invalid floor ID"
      });
    }

    // Find Existing Floor
    var cur = await floors.findOne({
      _id: new ObjectId(req.params.id),
      createdBy: new ObjectId(req.user.id)
    });

    if (!cur) {
      return res.status(404).json({
        Message: "Floor not found"
      });
    }

    // Validate Floor Name
    if (!input.floorName || input.floorName.trim().length < 2) {
      return res.status(400).json({
        Message: "Floor name is required and must contain at least 2 characters"
      });
    }

    if (input.floorName.trim().length > 100) {
      return res.status(400).json({
        Message: "Floor name cannot exceed 100 characters"
      });
    }

    // Validate Booth Capacity
    if (
      input.maxBooths === undefined ||
      !Number.isInteger(input.maxBooths) ||
      input.maxBooths < 1 ||
      input.maxBooths > 30
    ) {
      return res.status(400).json({
        Message: "Maximum booth capacity must be between 1 and 30"
      });
    }

    // Check Existing Booth Count
    var totalBooths = await booths.countDocuments({
      floorId: cur._id
    });

    if (input.maxBooths < totalBooths) {
      return res.status(409).json({
        Message: "Capacity cannot be less than existing booths",
        ExistingBooths: totalBooths
      });
    }

    // Prepare Updated Floor
    var set = {
      floorName: input.floorName.trim(),

      description: input.description || "",

      maxBooths: input.maxBooths,

      updatedAt: new Date()
    };

    // Update Floor
    await floors.updateOne(
      { _id: cur._id },
      { $set: set }
    );

    // Fetch Updated Floor
    var updated = await floors.findOne({
      _id: cur._id
    });

    return res.json({
      Message: "Floor updated successfully",
      Floor: updated
    });

  } catch (error) {
    console.log("UPDATE FLOOR ERROR:", error);
    return serverError(res, error);
  }
});


router.delete("/delete-floor/:id", async function (req, res) {
  try {

    // Validate Organizer ID
    if (!req.user || !ObjectId.isValid(req.user.id)) {
      return res.status(401).json({
        Message: "Unauthorized or invalid organizer"
      });
    }

    // Validate Floor ID
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({
        Message: "Invalid floor ID"
      });
    }

    // Find Floor
    var floor = await floors.findOne({
      _id: new ObjectId(req.params.id),
      createdBy: new ObjectId(req.user.id)
    });

    if (!floor) {
      return res.status(404).json({
        Message: "Floor not found"
      });
    }

    // Check Existing Booths
    var totalBooths = await booths.countDocuments({
      floorId: floor._id
    });

    if (totalBooths > 0) {
      return res.status(409).json({
        Message: "Cannot delete floor. Please delete all booths first.",
        TotalBooths: totalBooths
      });
    }

    // Delete Floor
    await floors.deleteOne({
      _id: floor._id,
      createdBy: new ObjectId(req.user.id)
    });

    return res.json({
      Message: "Floor deleted successfully",
      DeletedFloor: floor.floorName
    });

  } catch (error) {
    console.log("DELETE FLOOR ERROR:", error);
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


router.post(
  "/create-booth/:floorId",
  auth("Organizer"),
  async function (req, res) {
    try {
      var input = req.body;
      var floorId = req.params.floorId;

      // Validate Floor ID
      if (!ObjectId.isValid(floorId)) {
        return res.status(400).json({
          Message: "Invalid Floor ID"
        });
      }

      // Validate Booth Number
      if (
        !input.boothNumber ||
        typeof input.boothNumber !== "string" ||
        input.boothNumber.trim().length === 0
      ) {
        return res.status(400).json({
          Message: "Booth number is required"
        });
      }

      // Validate Booth Size
      if (
        !input.size ||
        typeof input.size !== "string" ||
        input.size.trim().length === 0
      ) {
        return res.status(400).json({
          Message: "Booth size is required"
        });
      }

      // Validate Notes
      if (
        input.notes !== undefined &&
        (typeof input.notes !== "string" || input.notes.length > 500)
      ) {
        return res.status(400).json({
          Message: "Notes must be a string with maximum 500 characters"
        });
      }

      // Check Floor Ownership
      var floor = await floors.findOne({
        _id: new ObjectId(floorId),
        createdBy: new ObjectId(req.user.id)
      });

      if (!floor) {
        return res.status(404).json({
          Message: "Floor not found or you do not own this floor"
        });
      }

      // Check Floor Status
      if (floor.status && floor.status !== "active") {
        return res.status(400).json({
          Message: "Cannot create booth on an inactive floor"
        });
      }

      // Check Booth Limit
      var count = await booths.countDocuments({
        floorId: floor._id
      });

      var maxBooths = floor.maxBooths || 30;

      if (count >= maxBooths) {
        return res.status(409).json({
          Message: "Maximum booth limit reached for this floor"
        });
      }

      // Check Duplicate Booth Number
      var boothNumber = input.boothNumber.trim().toUpperCase();

      var existingBooth = await booths.findOne({
        floorId: floor._id,
        boothNumber: boothNumber
      });

      if (existingBooth) {
        return res.status(409).json({
          Message: "Booth number already exists in this floor"
        });
      }

      // Create Booth
      var now = new Date();

      var doc = {
        floorId: floor._id,
        boothNumber: boothNumber,
        size: input.size.trim(),
        notes: input.notes ? input.notes.trim() : "",
        status: "available",
        exhibitorId: null,
        companyName: null,
        createdBy: new ObjectId(req.user.id),
        createdAt: now,
        updatedAt: now
      };

      var result = await booths.insertOne(doc);

      doc._id = result.insertedId;

      // Update Floor Booth Count
      await floors.updateOne(
        { _id: floor._id },
        {
          $inc: { boothCount: 1 },
          $set: { updatedAt: now }
        }
      );

      return res.status(201).json({
        Message: "Booth created successfully",
        Booth: boothView(doc)
      });

    } catch (error) {
      if (error && error.code === 11000) {
        return res.status(409).json({
          Message: "Booth number already exists in this floor"
        });
      }

      return serverError(res, error);
    }
  }
);



router.post(
  "/create-multiple-booths/:floorId",
  auth("Organizer"),
  async function (req, res) {
    try {
      var floorId = req.params.floorId;
      var input = req.body;

      // Validate Floor ID
      if (!ObjectId.isValid(floorId)) {
        return res.status(400).json({
          Message: "Invalid Floor ID"
        });
      }

      // Validate Booths Array
      if (!Array.isArray(input.booths) || input.booths.length === 0) {
        return res.status(400).json({
          Message: "Please provide at least one booth"
        });
      }

      if (input.booths.length > 30) {
        return res.status(400).json({
          Message: "Maximum 30 booths can be submitted at once"
        });
      }

      // Check Floor
      var floor = await floors.findOne({
        _id: new ObjectId(floorId)
      });

      if (!floor) {
        return res.status(404).json({
          Message: "Floor not found"
        });
      }

      // Check Existing Booth Count
      var count = await booths.countDocuments({
        floorId: floor._id
      });

      if (count + input.booths.length > (floor.maxBooths || 30)) {
        return res.status(409).json({
          Message: "Floor booth limit exceeded",
          RemainingBooths: (floor.maxBooths || 30) - count
        });
      }

      // Validate and Prepare Booths
      var boothNumbers = [];
      var documents = [];
      var now = new Date();

      for (var i = 0; i < input.booths.length; i++) {
        var b = input.booths[i];

        if (
          !b.boothNumber ||
          typeof b.boothNumber !== "string" ||
          !b.boothNumber.trim()
        ) {
          return res.status(400).json({
            Message: "Invalid booth number at index " + i
          });
        }

        if (
          !b.size ||
          typeof b.size !== "string" ||
          !b.size.trim()
        ) {
          return res.status(400).json({
            Message: "Invalid booth size at index " + i
          });
        }

        var number = b.boothNumber.trim().toUpperCase();

        if (boothNumbers.indexOf(number) !== -1) {
          return res.status(409).json({
            Message: "Duplicate booth number in request: " + number
          });
        }

        boothNumbers.push(number);

        var price = b.price === undefined ? 0 : b.price;

        if (
          typeof price !== "number" ||
          !Number.isFinite(price) ||
          price < 0
        ) {
          return res.status(400).json({
            Message: "Invalid price for booth " + number
          });
        }

        documents.push({
          floorId: floor._id,
          boothNumber: number,
          size: b.size.trim(),
          price: price,
          notes: b.notes || "",
          exhibitorId: null,
          companyName: null,
          createdBy: new ObjectId(req.user.id),
          createdAt: now,
          updatedAt: now
        });
      }

      // Check Existing Booth Numbers
      var existing = await booths.find({
        floorId: floor._id,
        boothNumber: { $in: boothNumbers }
      }).toArray();

      if (existing.length > 0) {
        return res.status(409).json({
          Message: "Some booth numbers already exist",
          ExistingBooths: existing.map(function (b) {
            return b.boothNumber;
          })
        });
      }

      // Insert All Booths
      var result = await booths.insertMany(documents);

      // Update Floor Count
      await floors.updateOne(
        { _id: floor._id },
        {
          $inc: { boothCount: result.insertedCount },
          $set: { updatedAt: now }
        }
      );

      return res.status(201).json({
        Message: "Booths created successfully",
        TotalCreated: result.insertedCount,
        Booths: documents.map(boothView)
      });

    } catch (error) {
      if (error && error.code === 11000) {
        return res.status(409).json({
          Message: "One or more booth numbers already exist"
        });
      }

      return serverError(res, error);
    }
  }
);


router.get(
  "/get-all-booths",
  auth("Organizer"),
  async function (req, res) {
    try {

      // Fetch All Booths
      var boothRecords = await booths.find({})
        .sort({ createdAt: -1 })
        .toArray();

      // Fetch Floor Details for Each Booth
      var boothList = await Promise.all(
        boothRecords.map(async function (booth) {

          var floor = await floors.findOne(
            { _id: booth.floorId },
            { projection: { floorName: 1 } }
          );

          return Object.assign(
            {},
            boothView(booth),
            {
              floorName: floor ? floor.floorName : "Unknown Floor"
            }
          );
        })
      );

      return res.status(200).json({
        Message: "All booths fetched successfully",
        TotalBooths: boothList.length,
        Booths: boothList
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);


router.get(
  "/get-booths/:floorId",
  auth("Organizer"),
  async function (req, res) {
    try {
      var floorId = req.params.floorId;

      // Validate Floor ID
      if (!ObjectId.isValid(floorId)) {
        return res.status(400).json({
          Message: "Invalid Floor ID"
        });
      }

      // Check Floor Exists
      var floor = await floors.findOne({
        _id: new ObjectId(floorId)
      });

      if (!floor) {
        return res.status(404).json({
          Message: "Floor not found"
        });
      }

      // Fetch All Booths of Selected Floor
      var boothRecords = await booths.find({
        floorId: floor._id
      })
      .sort({ boothNumber: 1 })
      .toArray();

      // Prepare Booth Response
      var boothList = boothRecords.map(function (booth) {
        return boothView(booth);
      });

      return res.status(200).json({
        Message: "Booths fetched successfully",
        Floor: {
          _id: floor._id,
          floorName: floor.floorName,
          maxBooths: floor.maxBooths,
          boothCount: boothRecords.length
        },
        TotalBooths: boothList.length,
        Booths: boothList
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);


router.get(
  "/get-booth/:floorId/:boothId",
  auth("Organizer"),
  async function (req, res) {
    try {
      var floorId = req.params.floorId;
      var boothId = req.params.boothId;

      // Validate IDs
      if (
        !ObjectId.isValid(floorId) ||
        !ObjectId.isValid(boothId)
      ) {
        return res.status(400).json({
          Message: "Invalid Floor ID or Booth ID"
        });
      }

      // Check Floor
      var floor = await floors.findOne({
        _id: new ObjectId(floorId)
      });

      if (!floor) {
        return res.status(404).json({
          Message: "Floor not found"
        });
      }

      // Find Specific Booth
      var booth = await booths.findOne({
        _id: new ObjectId(boothId),
        floorId: floor._id
      });

      if (!booth) {
        return res.status(404).json({
          Message: "Booth not found in this floor"
        });
      }

      return res.status(200).json({
        Message: "Booth fetched successfully",
        Floor: {
          _id: floor._id,
          floorName: floor.floorName
        },
        Booth: boothView(booth)
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);


router.put(
  "/update-booth/:floorId/:boothId",
  auth("Organizer"),
  async function (req, res) {
    try {
      var floorId = req.params.floorId;
      var boothId = req.params.boothId;
      var input = req.body;

      // Validate IDs
      if (
        !ObjectId.isValid(floorId) ||
        !ObjectId.isValid(boothId)
      ) {
        return res.status(400).json({
          Message: "Invalid Floor ID or Booth ID"
        });
      }

      // Validate Booth Number
      if (
        !input.boothNumber ||
        typeof input.boothNumber !== "string" ||
        !input.boothNumber.trim()
      ) {
        return res.status(400).json({
          Message: "Booth number is required"
        });
      }

      // Validate Booth Size
      if (
        !input.size ||
        typeof input.size !== "string" ||
        !input.size.trim()
      ) {
        return res.status(400).json({
          Message: "Booth size is required"
        });
      }

      // Validate Price
      if (
        typeof input.price !== "number" ||
        !Number.isFinite(input.price) ||
        input.price < 0
      ) {
        return res.status(400).json({
          Message: "Price must be a valid non-negative number"
        });
      }

      // Check Floor
      var floor = await floors.findOne({
        _id: new ObjectId(floorId)
      });

      if (!floor) {
        return res.status(404).json({
          Message: "Floor not found"
        });
      }

      // Check Booth
      var booth = await booths.findOne({
        _id: new ObjectId(boothId),
        floorId: floor._id
      });

      if (!booth) {
        return res.status(404).json({
          Message: "Booth not found in this floor"
        });
      }

      var boothNumber = input.boothNumber.trim().toUpperCase();

      // Check Duplicate Booth Number
      var existingBooth = await booths.findOne({
        floorId: floor._id,
        boothNumber: boothNumber,
        _id: { $ne: booth._id }
      });

      if (existingBooth) {
        return res.status(409).json({
          Message: "Booth number already exists in this floor"
        });
      }

      var now = new Date();

      // Update Booth
      await booths.updateOne(
        { _id: booth._id },
        {
          $set: {
            boothNumber: boothNumber,
            size: input.size.trim(),
            price: input.price,
            notes: input.notes || "",
            updatedAt: now
          }
        }
      );

      // Fetch Updated Booth
      var updatedBooth = await booths.findOne({
        _id: booth._id
      });

      return res.status(200).json({
        Message: "Booth updated successfully",
        Booth: boothView(updatedBooth)
      });

    } catch (error) {
      if (error && error.code === 11000) {
        return res.status(409).json({
          Message: "Booth number already exists in this floor"
        });
      }

      return serverError(res, error);
    }
  }
);


router.delete(
  "/delete-booth/:floorId/:boothId",
  auth("Organizer"),
  async function (req, res) {
    try {
      var floorId = req.params.floorId;
      var boothId = req.params.boothId;

      // Validate IDs
      if (
        !ObjectId.isValid(floorId) ||
        !ObjectId.isValid(boothId)
      ) {
        return res.status(400).json({
          Message: "Invalid Floor ID or Booth ID"
        });
      }

      // Find Floor
      var floor = await floors.findOne({
        _id: new ObjectId(floorId)
      });

      if (!floor) {
        return res.status(404).json({
          Message: "Floor not found"
        });
      }

      // Find Booth inside this Floor
      var booth = await booths.findOne({
        _id: new ObjectId(boothId),
        floorId: floor._id
      });

      if (!booth) {
        return res.status(404).json({
          Message: "Booth not found in this floor"
        });
      }

      // Prevent deletion if Booth is assigned
      if (booth.exhibitorId) {
        return res.status(409).json({
          Message: "Assigned booth cannot be deleted"
        });
      }

      // Delete Booth
      var result = await booths.deleteOne({
        _id: booth._id,
        floorId: floor._id
      });

      if (result.deletedCount === 0) {
        return res.status(404).json({
          Message: "Booth could not be deleted"
        });
      }

      // Decrease Floor booth count
      await floors.updateOne(
        { _id: floor._id },
        {
          $inc: { boothCount: -1 },
          $set: { updatedAt: new Date() }
        }
      );

      return res.status(200).json({
        Message: "Booth deleted successfully",
        DeletedBooth: {
          _id: booth._id,
          boothNumber: booth.boothNumber,
          floorId: booth.floorId
        }
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

// ==========================================
// BOOTH ALLOCATION MANAGEMENT APIs
// ==========================================


router.post(
  "/allocate-booth/:expoId/:boothId",
  auth("Organizer"),
  async function (req, res) {
    try {
      var expoId = req.params.expoId;
      var boothId = req.params.boothId;
      var input = req.body;

      // Validate IDs
      if (
        !ObjectId.isValid(expoId) ||
        !ObjectId.isValid(boothId)
      ) {
        return res.status(400).json({
          Message: "Invalid Expo ID or Booth ID"
        });
      }

      // Validate Price
      var price = input.price;

      if (
        typeof price !== "number" ||
        !Number.isFinite(price) ||
        price < 0
      ) {
        return res.status(400).json({
          Message: "Price must be a valid non-negative number"
        });
      }

      // Find Expo
      var expo = await expos.findOne({
        _id: new ObjectId(expoId)
      });

      if (!expo) {
        return res.status(404).json({
          Message: "Expo not found"
        });
      }

      // Find Booth
      var booth = await booths.findOne({
        _id: new ObjectId(boothId)
      });

      if (!booth) {
        return res.status(404).json({
          Message: "Booth not found"
        });
      }

      // Check if already allocated to this Expo
      var existingAllocation = await expoBoothAllocations.findOne({
        expoId: expo._id,
        boothId: booth._id
      });

      if (existingAllocation) {
        return res.status(409).json({
          Message: "This booth is already allocated to this Expo"
        });
      }

      // Check allocations in other Expos
      var previousAllocations = await expoBoothAllocations.find({
        boothId: booth._id
      }).toArray();

      for (var i = 0; i < previousAllocations.length; i++) {
        var otherExpo = await expos.findOne({
          _id: previousAllocations[i].expoId
        });

        if (!otherExpo) {
          continue;
        }

        var currentStart = new Date(expo.startDate);
        var currentEnd = new Date(expo.endDate);

        var otherStart = new Date(otherExpo.startDate);
        var otherEnd = new Date(otherExpo.endDate);

        // Check overlapping Expo dates
        if (
          currentStart <= otherEnd &&
          currentEnd >= otherStart
        ) {
          return res.status(409).json({
            Message: "This booth is already allocated to another Expo with overlapping dates",
            ConflictingExpo: otherExpo.title
          });
        }
      }

      // Create Allocation
      var now = new Date();

      var allocation = {
        expoId: expo._id,
        boothId: booth._id,
        floorId: booth.floorId,
        boothNumber: booth.boothNumber,

        price: price,

        exhibitorId: null,
        companyName: null,

        status: "Available",

        allocatedBy: new ObjectId(req.user.id),

        allocatedAt: now,
        createdAt: now,
        updatedAt: now
      };

      var result = await expoBoothAllocations.insertOne(
        allocation
      );

      allocation._id = result.insertedId;

      return res.status(201).json({
        Message: "Booth allocated to Expo successfully",
        Allocation: allocation
      });

    } catch (error) {
      if (error && error.code === 11000) {
        return res.status(409).json({
          Message: "This booth is already allocated to this Expo"
        });
      }

      return serverError(res, error);
    }
  }
);


// Purpose: Allocate multiple Floor-based booths to one Expo.


router.post(
  "/allocate-multiple-booths/:expoId",
  auth("Organizer"),
  async function (req, res) {
    try {
      var expoId = req.params.expoId;
      var input = req.body;

      // 1. Validate Expo ID
      if (!ObjectId.isValid(expoId)) {
        return res.status(400).json({
          Message: "Invalid Expo ID"
        });
      }

      // 2. Validate Booth IDs Array
      if (
        !Array.isArray(input.boothIds) ||
        input.boothIds.length === 0
      ) {
        return res.status(400).json({
          Message: "Please provide at least one Booth ID"
        });
      }

      if (input.boothIds.length > 500) {
        return res.status(400).json({
          Message: "Maximum 500 booths can be allocated at once"
        });
      }

      // 3. Validate Prices Array
      if (
        !Array.isArray(input.prices) ||
        input.prices.length !== input.boothIds.length
      ) {
        return res.status(400).json({
          Message: "Please provide a price for every booth"
        });
      }

      for (var i = 0; i < input.prices.length; i++) {
        if (
          typeof input.prices[i] !== "number" ||
          !Number.isFinite(input.prices[i]) ||
          input.prices[i] < 0
        ) {
          return res.status(400).json({
            Message: "Invalid price at index " + i
          });
        }
      }

      // 4. Validate Every Booth ID
      for (var i = 0; i < input.boothIds.length; i++) {
        if (!ObjectId.isValid(input.boothIds[i])) {
          return res.status(400).json({
            Message: "Invalid Booth ID at index " + i
          });
        }
      }

      // 5. Convert IDs
      var boothIds = input.boothIds.map(function (id) {
        return new ObjectId(id);
      });

      // 6. Check Duplicate IDs
      var uniqueIds = [
        ...new Set(boothIds.map(function (id) {
          return id.toString();
        }))
      ];

      if (uniqueIds.length !== boothIds.length) {
        return res.status(409).json({
          Message: "Duplicate Booth IDs are not allowed"
        });
      }

      // 7. Find Expo
      var expo = await expos.findOne({
        _id: new ObjectId(expoId)
      });

      if (!expo) {
        return res.status(404).json({
          Message: "Expo not found"
        });
      }

      // 8. Validate Expo Dates
      var expoStart = new Date(expo.startDate);
      var expoEnd = new Date(expo.endDate);

      if (
        isNaN(expoStart.getTime()) ||
        isNaN(expoEnd.getTime()) ||
        expoEnd <= expoStart
      ) {
        return res.status(400).json({
          Message: "Expo dates are invalid"
        });
      }

      // 9. Find Selected Booths
      var selectedBooths = await booths.find({
        _id: { $in: boothIds }
      }).toArray();

      if (selectedBooths.length !== boothIds.length) {
        return res.status(404).json({
          Message: "One or more Booths were not found",
          FoundBooths: selectedBooths.length,
          RequestedBooths: boothIds.length
        });
      }

      // 10. Check Already Assigned Booths
      var assignedBooths = selectedBooths.filter(function (booth) {
        return booth.exhibitorId;
      });

      if (assignedBooths.length > 0) {
        return res.status(409).json({
          Message: "Some booths are already assigned to exhibitors",
          BoothNumbers: assignedBooths.map(function (b) {
            return b.boothNumber;
          })
        });
      }

      // 11. Check Existing Allocations
      var existingAllocations = await expoBoothAllocations.find({
        boothId: { $in: boothIds }
      }).toArray();

      var conflicts = [];

      for (var j = 0; j < existingAllocations.length; j++) {
        var allocation = existingAllocations[j];

        if (allocation.expoId.toString() === expo._id.toString()) {
          conflicts.push({
            boothNumber: allocation.boothNumber,
            Reason: "Already allocated to this Expo"
          });

          continue;
        }

        var otherExpo = await expos.findOne({
          _id: allocation.expoId
        });

        if (!otherExpo) {
          continue;
        }

        var otherStart = new Date(otherExpo.startDate);
        var otherEnd = new Date(otherExpo.endDate);

        if (
          expoStart <= otherEnd &&
          expoEnd >= otherStart
        ) {
          conflicts.push({
            boothNumber: allocation.boothNumber,
            Reason: "Already allocated to another Expo with overlapping dates"
          });
        }
      }

      // 12. Stop if Conflicts Exist
      if (conflicts.length > 0) {
        return res.status(409).json({
          Message: "Booth allocation failed due to conflicts",
          Conflicts: conflicts
        });
      }

      // 13. Prepare Allocation Documents
      var now = new Date();

      var allocationDocuments = selectedBooths.map(function (booth) {
        var index = boothIds.findIndex(function (id) {
          return id.toString() === booth._id.toString();
        });

        return {
          expoId: expo._id,
          boothId: booth._id,
          floorId: booth.floorId,
          boothNumber: booth.boothNumber,

          price: input.prices[index],

          exhibitorId: null,
          companyName: null,
          status: "Available",

          allocatedBy: new ObjectId(req.user.id),
          allocatedAt: now,
          createdAt: now,
          updatedAt: now
        };
      });

      // 14. Insert Allocations
      await expoBoothAllocations.insertMany(
        allocationDocuments,
        { ordered: true }
      );

      // 15. Success Response
      return res.status(201).json({
        Message: "Multiple booths allocated successfully",
        Expo: {
          ExpoID: expo._id,
          Title: expo.title,
          StartDate: expo.startDate,
          EndDate: expo.endDate
        },
        TotalAllocated: allocationDocuments.length,
        AllocatedBooths: allocationDocuments
      });

    } catch (error) {
      if (error && error.code === 11000) {
        return res.status(409).json({
          Message: "One or more booths have already been allocated"
        });
      }

      return serverError(res, error);
    }
  }
);



router.get(
  "/get-all-allocated-booths",
  async function (req, res) {
    try {

      // Fetch All Allocations
      var allocations = await expoBoothAllocations.find({})
        .sort({ allocatedAt: -1 })
        .toArray();

      // Fetch Related Expo, Booth and Floor Details
      var allocatedBooths = await Promise.all(
        allocations.map(async function (allocation) {

          var expo = await expos.findOne({
            _id: allocation.expoId
          });

          var booth = await booths.findOne({
            _id: allocation.boothId
          });

          var floor = await floors.findOne({
            _id: allocation.floorId
          });

          return Object.assign({}, allocation, {
            expoTitle: expo ? expo.title : "Unknown Expo",
            boothDetails: booth ? boothView(booth) : null,
            floorName: floor ? floor.floorName : "Unknown Floor"
          });

        })
      );

      return res.status(200).json({
        Message: "All allocated booths fetched successfully",
        TotalAllocatedBooths: allocatedBooths.length,
        AllocatedBooths: allocatedBooths
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

router.get(
  "/get-allocated-booths/:expoId",
  async function (req, res) {
    try {
      var expoId = req.params.expoId;

      // Validate Expo ID
      if (!ObjectId.isValid(expoId)) {
        return res.status(400).json({
          Message: "Invalid Expo ID"
        });
      }

      // Check Expo Exists
      var expo = await expos.findOne({
        _id: new ObjectId(expoId)
      });

      if (!expo) {
        return res.status(404).json({
          Message: "Expo not found"
        });
      }

      // Fetch Allocated Booths
      var allocations = await expoBoothAllocations.find({
        expoId: expo._id
      }).sort({ allocatedAt: -1 }).toArray();

      // Fetch Booth and Floor Details
      var allocatedBooths = await Promise.all(
        allocations.map(async function (allocation) {

          var booth = await booths.findOne({
            _id: allocation.boothId
          });

          var floor = await floors.findOne({
            _id: allocation.floorId
          });

          return Object.assign({}, allocation, {
            boothDetails: booth ? boothView(booth) : null,
            floorName: floor ? floor.floorName : "Unknown Floor"
          });
        })
      );

      return res.status(200).json({
        Message: "Allocated booths fetched successfully",
        Expo: {
          _id: expo._id,
          title: expo.title
        },
        TotalAllocatedBooths: allocatedBooths.length,
        AllocatedBooths: allocatedBooths
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);


router.get(
  "/get-allocated-booth/:expoId/:boothId",
  async function (req, res) {
    try {

      var expoId = req.params.expoId;
      var boothId = req.params.boothId;

      // Validate IDs
      if (
        !ObjectId.isValid(expoId) ||
        !ObjectId.isValid(boothId)
      ) {
        return res.status(400).json({
          Message: "Invalid Expo ID or Booth ID"
        });
      }

      // Check Expo
      var expo = await expos.findOne({
        _id: new ObjectId(expoId)
      });

      if (!expo) {
        return res.status(404).json({
          Message: "Expo not found"
        });
      }

      // Find Allocation
      var allocation = await expoBoothAllocations.findOne({
        expoId: expo._id,
        boothId: new ObjectId(boothId)
      });

      if (!allocation) {
        return res.status(404).json({
          Message: "This booth is not allocated to this Expo"
        });
      }

      // Fetch Booth Details
      var booth = await booths.findOne({
        _id: allocation.boothId
      });

      // Fetch Floor Details
      var floor = await floors.findOne({
        _id: allocation.floorId
      });

      return res.status(200).json({
        Message: "Allocated booth fetched successfully",

        Expo: {
          _id: expo._id,
          title: expo.title
        },

        Allocation: allocation,

        Booth: booth ? boothView(booth) : null,

        Floor: floor ? {
          _id: floor._id,
          floorName: floor.floorName
        } : null
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);


router.put(
  "/update-allocated-booth/:expoId/:boothId",
  async function (req, res) {
    try {

      var expoId = req.params.expoId;
      var boothId = req.params.boothId;

      // Validate IDs
      if (
        !ObjectId.isValid(expoId) ||
        !ObjectId.isValid(boothId)
      ) {
        return res.status(400).json({
          Message: "Invalid Expo ID or Booth ID"
        });
      }

      // Validate Input
      var status = req.body.status;
      var notes = req.body.notes;

      if (
        status === undefined &&
        notes === undefined
      ) {
        return res.status(400).json({
          Message: "At least one allocation field is required"
        });
      }

      // Allowed Status Values
      var allowedStatuses = [
        "Available",
        "Assigned"
      ];

      if (
        status !== undefined &&
        allowedStatuses.indexOf(status) === -1
      ) {
        return res.status(400).json({
          Message: "Invalid allocation status"
        });
      }

      // Check Expo
      var expo = await expos.findOne({
        _id: new ObjectId(expoId)
      });

      if (!expo) {
        return res.status(404).json({
          Message: "Expo not found"
        });
      }

      // Check Allocation
      var allocation = await expoBoothAllocations.findOne({
        expoId: expo._id,
        boothId: new ObjectId(boothId)
      });

      if (!allocation) {
        return res.status(404).json({
          Message: "Booth is not allocated to this Expo"
        });
      }

      // Prevent Manual Status Change
      if (
        status !== undefined &&
        status !== allocation.status
      ) {
        return res.status(400).json({
          Message: "Allocation status is managed through exhibitor booking approval"
        });
      }

      // Prepare Update
      var updateData = {
        updatedAt: new Date()
      };

      if (notes !== undefined) {
        updateData.notes = notes;
      }

      // Update Allocation
      var result = await expoBoothAllocations.findOneAndUpdate(
        {
          _id: allocation._id
        },
        {
          $set: updateData
        },
        {
          returnDocument: "after"
        }
      );

      var updatedAllocation =
        result && result.value
          ? result.value
          : result;

      return res.status(200).json({
        Message: "Booth allocation updated successfully",
        Allocation: updatedAllocation
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);


router.delete(
  "/delete-allocated-booth/:expoId/:boothId",
  async function (req, res) {
    try {

      var expoId = req.params.expoId;
      var boothId = req.params.boothId;

      // Validate IDs
      if (
        !ObjectId.isValid(expoId) ||
        !ObjectId.isValid(boothId)
      ) {
        return res.status(400).json({
          Message: "Invalid Expo ID or Booth ID"
        });
      }

      // Check Expo
      var expo = await expos.findOne({
        _id: new ObjectId(expoId)
      });

      if (!expo) {
        return res.status(404).json({
          Message: "Expo not found"
        });
      }

      // Find Allocation
      var allocation = await expoBoothAllocations.findOne({
        expoId: expo._id,
        boothId: new ObjectId(boothId)
      });

      if (!allocation) {
        return res.status(404).json({
          Message: "Booth is not allocated to this Expo"
        });
      }

      // Prevent deletion if booth is assigned
      if (
        allocation.status === "Assigned" ||
        allocation.exhibitorId
      ) {
        return res.status(409).json({
          Message: "Assigned booth cannot be removed. Remove exhibitor assignment first."
        });
      }

      // Check Original Booth Assignment
      var booth = await booths.findOne({
        _id: allocation.boothId
      });

      if (booth && booth.exhibitorId) {
        return res.status(409).json({
          Message: "Booth is currently assigned to an exhibitor"
        });
      }

      // Delete Allocation Only
      await expoBoothAllocations.deleteOne({
        _id: allocation._id
      });

      return res.status(200).json({
        Message: "Booth allocation removed successfully",
        RemovedAllocation: allocation,
        Note: "Original booth remains available in its floor."
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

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
// put /organizer/expos/:id/booths/:boothId
// API Name : Update Booth
// Purpose  : Edits booth details or position (re-checks floor-plan fit and overlap).
// Role     : Organizer / Admin (Bearer token)
router.put("/expos/:id/booths/:boothId", validate(updateBoothSchema), withExpo, async function (req, res) {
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

// Purpose  : Adds a session to the expo schedule (checks room / speaker clashes and expo dates).
router.post("/expo-session/:id", validate(createSessionSchema), withExpo, async function (req, res) {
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
      sessionType: input.sessionType || "session",
      status: input.status || "scheduled",
      createdAt: now,
      updatedAt: now,
    };
    var r = await sessions.insertOne(doc);
    doc._id = r.insertedId;
    await notify(await expoAudience(req.expo._id), "schedule_updated", "Schedule updated", "\"" + doc.title + "\" was added to " + req.expo.title + ".", { expoId: req.expo._id, sessionId: doc._id });
    broadcast("schedule_updated", { expoId: req.expo._id, sessionId: doc._id });
    return res.status(201).json({ Message: "Session created", Session: doc });
  } catch (error) {
    return serverError(res, error);
  }
});

// Purpose  : Returns the expo schedule in time order.
router.get("/get-expo-sessions/:id", withExpo, async function (req, res) {
  try {
    var list = await sessions.find({ expoId: req.expo._id }).sort({ startTime: 1 }).limit(1000).toArray();
    return res.json({ Sessions: list });
  } catch (error) {
    return serverError(res, error);
  }
});

// Purpose  : Get one session.

router.get("/get-single-expo-session/:id/:sessionId", withExpo, async function (req, res) {
  try {
    var s = await sessions.findOne({ _id: new ObjectId(req.params.sessionId), expoId: req.expo._id });
    if (!s) return res.status(404).json({ Message: "Session not found" });
    return res.json({ Session: s });
  } catch (error) {
    return serverError(res, error);
  }
});

// Purpose  : Edits a session (time, room, speaker, topic, capacity) with clash checks.
router.put("/update-expo-session/:id/:sessionId", validate(updateSessionSchema), withExpo, async function (req, res) {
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

// Purpose  : Deletes a session together with its registrations and bookmarks.
router.delete("/delete-expo-session/:id/:sessionId", withExpo, async function (req, res) {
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
// Purpose  : Booth, engagement, session-popularity and booth-traffic numbers for one expo.
router.get("/expo-analytics/:id", withExpo, async function (req, res) {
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

/* ============================================================
   ATTENDEE MANAGEMENT APIs
   All routes are protected by Organizer/Admin authentication
============================================================ */

// Update a user's wallet balance.
router.put("/update-wallet/:userId", async function (req, res) {
  try {
    var walletBalance = req.body && req.body.walletBalance;

    if (typeof walletBalance !== "number" || !Number.isFinite(walletBalance) || walletBalance < 0) {
      return res.status(400).json({
        Message: "walletBalance must be a finite number of 0 or more"
      });
    }

    if (!ObjectId.isValid(req.params.userId)) {
      return res.status(400).json({ Message: "Invalid userId" });
    }

    var result = await users.updateOne(
      { _id: new ObjectId(req.params.userId) },
      {
        $set: {
          walletBalance: walletBalance,
          updatedAt: new Date()
        }
      }
    );

    if (result.matchedCount === 0) {
      return res.status(404).json({ Message: "User not found" });
    }

    var updatedUser = await users.findOne(
      { _id: new ObjectId(req.params.userId) },
      { projection: { password: 0, passwordHash: 0 } }
    );

    return res.status(200).json({
      Message: "Wallet balance updated successfully",
      Data: {
        userId: String(updatedUser._id),
        walletBalance: updatedUser.walletBalance
      }
    });
  } catch (error) {
    return serverError(res, error);
  }
});

// Get All Pending Attendees
router.get("/pending-attendees", async function (req, res) {
    try {
        var data = await users.find(
            {
                role: "Attendee",
                status: "pending"
            },
            {
                projection: { password: 0, passwordHash: 0 }
            }
        ).sort({ createdAt: -1 }).toArray();

        return res.status(200).json({
            Message: "Pending attendees fetched successfully",
            Total: data.length,
            Data: data
        });
    } catch (error) {
        return serverError(res, error);
    }
});


// Get All Active Attendees
router.get("/attendees", async function (req, res) {
    try {
        var data = await users.find(
            {
                role: "Attendee",
                status: "active",
                emailVerified: true,
                isSuspended: { $ne: true }
            },
            {
                projection: { password: 0, passwordHash: 0 }
            }
        ).sort({ createdAt: -1 }).toArray();

        return res.status(200).json({
            Message: "Attendees fetched successfully",
            Total: data.length,
            Data: data
        });
    } catch (error) {
        return serverError(res, error);
    }
});

// List ticket bookings for the organizer attendee dashboard.
router.get("/ticket-bookings", async function (req, res) {
    try {
        var q = parseQuery(z.object(Object.assign({}, pageFields)), req, res);
        if (!q) return;
        var filter = {};
        if (String(req.user.role || "").toLowerCase() !== "admin") {
            if (!ObjectId.isValid(req.user.id)) {
                return res.status(401).json({ Message: "Unauthorized or invalid organizer" });
            }
            var ownedExpoIds = await expos.distinct("_id", {
                createdBy: new ObjectId(req.user.id)
            });
            filter.eventId = { $in: ownedExpoIds };
        }
        var total = await ticketBookings.countDocuments(filter);
        var list = await ticketBookings.aggregate([
            { $match: filter },
            { $sort: { createdAt: -1, _id: -1 } },
            { $skip: (q.page - 1) * q.limit },
            { $limit: q.limit },
            {
                $project: {
                    _id: 1,
                    eventId: 1,
                    fullName: 1,
                    email: 1,
                    eventTitle: 1,
                    eventDate: 1,
                    eventTime: 1,
                    eventLocation: 1,
                    ticketTypeId: 1,
                    ticketType: 1,
                    quantity: 1,
                    totalAmount: 1,
                    currency: 1,
                    status: 1,
                    paymentStatus: 1,
                    paymentMethod: 1,
                    isDemoPayment: 1,
                    bookingReference: 1,
                    bookedAt: { $ifNull: ["$bookedAt", "$createdAt"] },
                    tickets: {
                        $map: {
                            input: { $ifNull: ["$tickets", []] },
                            as: "ticket",
                            in: {
                                ticketId: "$$ticket.ticketId",
                                checkedInAt: "$$ticket.checkedInAt"
                            }
                        }
                    }
                }
            }
        ]).toArray();

        return res.status(200).json({
            Page: q.page,
            Limit: q.limit,
            Total: total,
            Bookings: list
        });
    } catch (error) {
        return serverError(res, error);
    }
});


// Get Specific Attendee Profile
router.get("/attendee-profile/:id", async function (req, res) {
    try {
        var attendee = await users.findOne(
            {
                _id: new ObjectId(req.params.id),
                role: "Attendee"
            },
            {
                projection: { password: 0, passwordHash: 0 }
            }
        );

        if (!attendee) {
            return res.status(404).json({
                Message: "Attendee not found"
            });
        }

        return res.status(200).json({
            Message: "Attendee profile fetched successfully",
            Data: attendee
        });
    } catch (error) {
        return serverError(res, error);
    }
});


// Update Specific Attendee
router.put("/update-attendee/:id", async function (req, res) {
    try {
        var allowedFields = [
            "name",
            "phone",
            "city",
            "address",
            "bio",
            "profileImage"
        ];

        var updateData = {};

        allowedFields.forEach(function (field) {
            if (req.body[field] !== undefined) {
                updateData[field] = req.body[field];
            }
        });

        if (Object.keys(updateData).length === 0) {
            return res.status(400).json({
                Message: "Please provide valid attendee details to update"
            });
        }

        updateData.updatedAt = new Date();

        var result = await users.updateOne(
            {
                _id: new ObjectId(req.params.id),
                role: "Attendee"
            },
            {
                $set: updateData
            }
        );

        if (result.matchedCount === 0) {
            return res.status(404).json({
                Message: "Attendee not found"
            });
        }

        var updatedAttendee = await users.findOne(
            { _id: new ObjectId(req.params.id) },
            { projection: { password: 0, passwordHash: 0 } }
        );

        return res.status(200).json({
            Message: "Attendee updated successfully",
            Data: updatedAttendee
        });
    } catch (error) {
        return serverError(res, error);
    }
});


// Delete Specific Attendee
router.delete("/delete-attendee/:id", async function (req, res) {
    try {
        var attendee = await users.findOne({
            _id: new ObjectId(req.params.id),
            role: "Attendee"
        });

        if (!attendee) {
            return res.status(404).json({
                Message: "Attendee not found"
            });
        }

        await users.deleteOne({
            _id: new ObjectId(req.params.id),
            role: "Attendee"
        });

        await refreshTokens.deleteMany({
            userId: attendee._id
        });

        await otps.deleteMany({
            email: attendee.email
        });

        return res.status(200).json({
            Message: "Attendee deleted successfully"
        });
    } catch (error) {
        return serverError(res, error);
    }
});


// Temporarily Suspend Attendee
router.put("/suspend-attendee/:id", async function (req, res) {
    try {
        var reason = req.body.reason;

        if (!reason || typeof reason !== "string" || !reason.trim()) {
            return res.status(400).json({
                Message: "Suspension reason is required"
            });
        }

        var result = await users.updateOne(
            {
                _id: new ObjectId(req.params.id),
                role: "Attendee",
                status: "active",
                emailVerified: true,
                isSuspended: { $ne: true }
            },
            {
                $set: {
                    isSuspended: true,
                    suspensionReason: reason.trim(),
                    suspendedAt: new Date()
                }
            }
        );

        if (result.matchedCount === 0) {
            var attendee = await users.findOne({
                _id: new ObjectId(req.params.id),
                role: "Attendee"
            });

            if (!attendee) {
                return res.status(404).json({
                    Message: "Attendee not found"
                });
            }

            return res.status(400).json({
                Message: "Attendee is not active or is already suspended"
            });
        }

        return res.status(200).json({
            Message: "Attendee suspended successfully"
        });
    } catch (error) {
        return serverError(res, error);
    }
});


// Get All Suspended Attendees
router.get("/suspended-attendees", async function (req, res) {
    try {
        var data = await users.find(
            {
                role: "Attendee",
                isSuspended: true
            },
            {
                projection: { password: 0, passwordHash: 0 }
            }
        ).sort({ suspendedAt: -1 }).toArray();

        return res.status(200).json({
            Message: "Suspended attendees fetched successfully",
            Total: data.length,
            Data: data
        });
    } catch (error) {
        return serverError(res, error);
    }
});


// Get Specific Suspended Attendee Profile
router.get("/suspended-attendee-profile/:id", async function (req, res) {
    try {
        var attendee = await users.findOne(
            {
                _id: new ObjectId(req.params.id),
                role: "Attendee",
                isSuspended: true
            },
            {
                projection: { password: 0, passwordHash: 0 }
            }
        );

        if (!attendee) {
            return res.status(404).json({
                Message: "Suspended attendee not found"
            });
        }

        return res.status(200).json({
            Message: "Suspended attendee profile fetched successfully",
            Data: attendee
        });
    } catch (error) {
        return serverError(res, error);
    }
});


// Reactivate Suspended Attendee
router.put("/reactivate-attendee/:id", async function (req, res) {
    try {
        var attendee = await users.findOne({
            _id: new ObjectId(req.params.id),
            role: "Attendee"
        });

        if (!attendee) {
            return res.status(404).json({
                Message: "Attendee not found"
            });
        }

        if (!attendee.emailVerified || attendee.status !== "active") {
            return res.status(400).json({
                Message: "Attendee email must be verified and account must be active"
            });
        }

        if (attendee.isSuspended !== true) {
            return res.status(400).json({
                Message: "Attendee is not suspended"
            });
        }

        await users.updateOne(
            {
                _id: attendee._id,
                role: "Attendee",
                isSuspended: true
            },
            {
                $set: {
                    isSuspended: false,
                    reactivatedAt: new Date()
                },
                $unset: {
                    suspensionReason: "",
                    suspendedAt: ""
                }
            }
        );

        return res.status(200).json({
            Message: "Attendee reactivated successfully"
        });
    } catch (error) {
        return serverError(res, error);
    }
});


// Get All Reactivated Attendees
router.get("/reactivated-attendees", async function (req, res) {
    try {
        var data = await users.find(
            {
                role: "Attendee",
                reactivatedAt: { $exists: true },
                isSuspended: false
            },
            {
                projection: { password: 0, passwordHash: 0 }
            }
        ).sort({ reactivatedAt: -1 }).toArray();

        return res.status(200).json({
            Message: "Reactivated attendees fetched successfully",
            Total: data.length,
            Data: data
        });
    } catch (error) {
        return serverError(res, error);
    }
});


// Get Specific Reactivated Attendee Profile
router.get("/reactivated-attendee-profile/:id", async function (req, res) {
    try {
        var attendee = await users.findOne(
            {
                _id: new ObjectId(req.params.id),
                role: "Attendee",
                reactivatedAt: { $exists: true },
                isSuspended: false
            },
            {
                projection: { password: 0, passwordHash: 0 }
            }
        );

        if (!attendee) {
            return res.status(404).json({
                Message: "Reactivated attendee not found"
            });
        }

        return res.status(200).json({
            Message: "Reactivated attendee profile fetched successfully",
            Data: attendee
        });
    } catch (error) {
        return serverError(res, error);
    }
});


//  Get Active Attendees Account List
router.get("/activate-attendees-account-list", async function (req, res) {
    try {
        var data = await users.find(
            {
                role: "Attendee",
                status: "active",
                emailVerified: true,
                isSuspended: { $ne: true }
            },
            {
                projection: { password: 0, passwordHash: 0 }
            }
        ).sort({ createdAt: -1 }).toArray();

        return res.status(200).json({
            Message: "Active attendee accounts fetched successfully",
            Total: data.length,
            Data: data
        });
    } catch (error) {
        return serverError(res, error);
    }
});


// Get Deactivated Attendees Account List
router.get("/deactivate-attendees-account-list", async function (req, res) {
    try {
        var data = await users.find(
            {
                role: "Attendee",
                $or: [
                    { status: "inactive" },
                    { isDeactivated: true }
                ]
            },
            {
                projection: { password: 0, passwordHash: 0 }
            }
        ).sort({ updatedAt: -1 }).toArray();

        return res.status(200).json({
            Message: "Deactivated attendee accounts fetched successfully",
            Total: data.length,
            Data: data
        });
    } catch (error) {
        return serverError(res, error);
    }
});


// Attendee Summary
router.get("/attendee-summary", async function (req, res) {
    try {
        var total = await users.countDocuments({
            role: "Attendee"
        });

        var pending = await users.countDocuments({
            role: "Attendee",
            status: "pending"
        });

        var active = await users.countDocuments({
            role: "Attendee",
            status: "active",
            emailVerified: true,
            isSuspended: { $ne: true }
        });

        var suspended = await users.countDocuments({
            role: "Attendee",
            isSuspended: true
        });

        var reactivated = await users.countDocuments({
            role: "Attendee",
            reactivatedAt: { $exists: true },
            isSuspended: false
        });

        var deactivated = await users.countDocuments({
            role: "Attendee",
            $or: [
                { status: "inactive" },
                { isDeactivated: true }
            ]
        });

        return res.status(200).json({
            Message: "Attendee summary fetched successfully",
            Data: {
                totalAttendees: total,
                pendingAttendees: pending,
                activeAttendees: active,
                suspendedAttendees: suspended,
                reactivatedAttendees: reactivated,
                deactivatedAttendees: deactivated
            }
        });
    } catch (error) {
        return serverError(res, error);
    }
});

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

// Purpose  : Approves a pending exhibitor request and emails the user.

router.put("/approve-exhibitor/:requestId", function (req, res) {
    return reviewApplication(req, res, "approved");
});

// Purpose  : Rejects a pending exhibitor request and emails the user.

router.put("/reject-exhibitor/:requestId", function (req, res) {
    return reviewApplication(req, res, "rejected");
});


// Purpose  : Changes an existing Exhibitor's role back to Attendee.

router.put("/exhibitor-to-attendee/:userId", async function (req, res) {
    try {
        const { userId } = req.params;

        if (!ObjectId.isValid(userId)) {
            return res.status(400).json({
                Message: "Invalid user ID"
            });
        }

        const users = db.collection("users");

        const user = await users.findOne({
            _id: new ObjectId(userId)
        });

        if (!user) {
            return res.status(404).json({
                Message: "User not found"
            });
        }

        if (user.role !== "Exhibitor") {
            return res.status(400).json({
                Message: "User is not an Exhibitor"
            });
        }

        await users.updateOne(
            { _id: new ObjectId(userId) },
            {
                $set: {
                    role: "Attendee",
                    updatedAt: new Date()
                },
                $unset: {
                    companyName: ""
                }
            }
        );

        return res.status(200).json({
            Message: "Exhibitor successfully converted to Attendee"
        });

    } catch (error) {
        console.error("Convert Exhibitor Error:", error);

        return res.status(500).json({
            Message: "Internal server error"
        });
    }
});


// Purpose  : Converts an existing Attendee into an Exhibitor.

router.put("/attendee-to-exhibitor/:userId", async function (req, res) {
    try {
        const { userId } = req.params;

        if (!ObjectId.isValid(userId)) {
            return res.status(400).json({
                Message: "Invalid user ID"
            });
        }

        const users = db.collection("users");

        const user = await users.findOne({
            _id: new ObjectId(userId)
        });

        if (!user) {
            return res.status(404).json({
                Message: "User not found"
            });
        }

        if (user.role !== "Attendee") {
            return res.status(400).json({
                Message: "User is not an Attendee"
            });
        }

        const { companyName } = req.body;

        if (!companyName || !companyName.trim()) {
            return res.status(400).json({
                Message: "Company name is required"
            });
        }

        await users.updateOne(
            { _id: new ObjectId(userId) },
            {
                $set: {
                    role: "Exhibitor",
                    companyName: companyName.trim(),
                    updatedAt: new Date()
                }
            }
        );

        return res.status(200).json({
            Message: "Attendee successfully converted to Exhibitor"
        });

    } catch (error) {
        console.error("Convert Attendee Error:", error);

        return res.status(500).json({
            Message: "Internal server error"
        });
    }
});

// Purpose  : Permanently deletes an Exhibitor account.

router.delete("/delete-exhibitor/:userId", async function (req, res) {
    try {
        const { userId } = req.params;

        if (!ObjectId.isValid(userId)) {
            return res.status(400).json({
                Message: "Invalid user ID"
            });
        }

        const users = db.collection("users");
        const exhibitorRequests = db.collection("exhibitor_requests");

        const user = await users.findOne({
            _id: new ObjectId(userId)
        });

        if (!user) {
            return res.status(404).json({
                Message: "Exhibitor not found"
            });
        }

        if (user.role !== "Exhibitor") {
            return res.status(400).json({
                Message: "This user is not an Exhibitor"
            });
        }

        await users.deleteOne({
            _id: new ObjectId(userId)
        });

        await exhibitorRequests.deleteMany({
            userId: new ObjectId(userId)
        });

        return res.status(200).json({
            Message: "Exhibitor account permanently deleted successfully"
        });

    } catch (error) {
        console.error("Delete Exhibitor Error:", error);

        return res.status(500).json({
            Message: "Internal server error"
        });
    }
});

// Purpose  : Fetch all exhibitor applications waiting for approval.

router.get("/pending-exhibitor-requests", async function (req, res) {
    try {
        const requests = await db.collection("exhibitor_requests")
            .find({ status: "pending" })
            .sort({ createdAt: -1 })
            .toArray();

        return res.status(200).json({
            Message: "Pending exhibitor requests fetched successfully",
            Total: requests.length,
            Data: requests
        });

    } catch (error) {
        console.error("Pending Requests Error:", error);

        return res.status(500).json({
            Message: "Internal server error"
        });
    }
});

// Purpose  : Fetch all approved exhibitor applications.

router.get("/approved-exhibitor-requests", async function (req, res) {
    try {
        const requests = await db.collection("exhibitor_requests")
            .find({ status: "approved" })
            .sort({ createdAt: -1 })
            .toArray();

        return res.status(200).json({
            Message: "Approved exhibitor requests fetched successfully",
            Total: requests.length,
            Data: requests
        });

    } catch (error) {
        console.error("Approved Requests Error:", error);

        return res.status(500).json({
            Message: "Internal server error"
        });
    }
});

// Purpose  : Fetch all rejected exhibitor applications.

router.get("/rejected-exhibitor-requests", async function (req, res) {
    try {
        const requests = await db.collection("exhibitor_requests")
            .find({ status: "rejected" })
            .sort({ createdAt: -1 })
            .toArray();

        return res.status(200).json({
            Message: "Rejected exhibitor requests fetched successfully",
            Total: requests.length,
            Data: requests
        });

    } catch (error) {
        console.error("Rejected Requests Error:", error);

        return res.status(500).json({
            Message: "Internal server error"
        });
    }
});

// Purpose  : Temporarily suspends an exhibitor account.

router.put("/suspend-exhibitor/:userId", async function (req, res) {
    try {
        const { userId } = req.params;
        const { reason } = req.body;

        if (!ObjectId.isValid(userId)) {
            return res.status(400).json({
                Message: "Invalid user ID"
            });
        }

        if (!reason || typeof reason !== "string" || !reason.trim()) {
            return res.status(400).json({
                Message: "Suspension reason is required"
            });
        }

        const users = db.collection("users");

        const result = await users.updateOne(
            {
                _id: new ObjectId(userId),
                role: "Exhibitor",
                isSuspended: { $ne: true }
            },
            {
                $set: {
                    isSuspended: true,
                    suspensionReason: reason.trim(),
                    suspendedAt: new Date()
                }
            }
        );

        if (result.matchedCount === 0) {
            const user = await users.findOne({
                _id: new ObjectId(userId)
            });

            if (!user) {
                return res.status(404).json({
                    Message: "User not found"
                });
            }

            if (user.role !== "Exhibitor") {
                return res.status(400).json({
                    Message: "User is not an Exhibitor"
                });
            }

            return res.status(400).json({
                Message: "Exhibitor account is already suspended"
            });
        }

        return res.status(200).json({
            Message: "Exhibitor account suspended successfully"
        });

    } catch (error) {
        console.error("Suspend Exhibitor Error:", error);

        return res.status(500).json({
            Message: "Internal server error"
        });
    }
});

// Get All Suspended Exhibitors

router.get("/suspended-exhibitors", async function (req, res) {
  try {
    await ready;

    var suspendedExhibitors = await users.find(
      {
        role: "Exhibitor",
        isSuspended: true
      },
      {
        projection: {
          password: 0,
          passwordHash: 0
        }
      }
    ).sort({ createdAt: -1 }).toArray();

    return res.status(200).json({
      Message: "Suspended Exhibitors fetched successfully",
      Total: suspendedExhibitors.length,
      Data: suspendedExhibitors
    });

  } catch (error) {
    console.log("Get Suspended Exhibitors Error:", error);

    return res.status(500).json({
      Message: "Internal Server Error"
    });
  }
});

// Purpose  : Reactivates a previously suspended exhibitor account.

router.put("/reactivate-exhibitor/:userId", async function (req, res) {
    try {
        const { userId } = req.params;

        if (!ObjectId.isValid(userId)) {
            return res.status(400).json({
                Message: "Invalid user ID"
            });
        }

        const users = db.collection("users");

        const result = await users.updateOne(
            {
                _id: new ObjectId(userId),
                role: "Exhibitor",
                isSuspended: true
            },
            {
                $set: {
                    isSuspended: false,
                    reactivatedAt: new Date()
                },
                $unset: {
                    suspensionReason: "",
                    suspendedAt: ""
                }
            }
        );

        if (result.matchedCount === 0) {
            const user = await users.findOne({
                _id: new ObjectId(userId)
            });

            if (!user) {
                return res.status(404).json({
                    Message: "User not found"
                });
            }

            if (user.role !== "Exhibitor") {
                return res.status(400).json({
                    Message: "User is not an Exhibitor"
                });
            }

            return res.status(400).json({
                Message: "Exhibitor account is not suspended"
            });
        }

        return res.status(200).json({
            Message: "Exhibitor account reactivated successfully"
        });

    } catch (error) {
        console.error("Reactivate Exhibitor Error:", error);

        return res.status(500).json({
            Message: "Internal server error"
        });
    }
});


router.get("/reactivated-exhibitors", async function (req, res) {
  try {
    await ready;

    var reactivatedExhibitors = await users.find(
      {
        role: "Exhibitor",
        isSuspended: false
      },
      {
        projection: {
          password: 0,
          passwordHash: 0
        }
      }
    ).sort({ createdAt: -1 }).toArray();

    return res.status(200).json({
      Message: "Reactivated Exhibitors fetched successfully",
      Total: reactivatedExhibitors.length,
      Data: reactivatedExhibitors
    });

  } catch (error) {
    console.log("Get Reactivated Exhibitors Error:", error);

    return res.status(500).json({
      Message: "Internal Server Error"
    });
  }
});


/* ============================================================
   EXPO APPLICATION MANAGEMENT
   ============================================================ */


/* ============================================================
   LIST EXPO APPLICATIONS
    ============================================================ */

router.get("/expo-applications", async function (req, res) {
  try {
    var page = parseInt(req.query.page) || 1;
    var limit = parseInt(req.query.limit) || 20;

    page = Math.max(1, page);
    limit = Math.min(100, Math.max(1, limit));

    var match = {};

    if (req.query.expoId) {
      if (!ObjectId.isValid(req.query.expoId)) {
        return res.status(400).json({ Message: "Invalid Expo ID" });
      }

      match.expoId = new ObjectId(req.query.expoId);
    }

    if (req.query.status) {
      var allowedStatuses = ["pending", "approved", "rejected", "withdrawn"];

      if (!allowedStatuses.includes(req.query.status)) {
        return res.status(400).json({ Message: "Invalid application status" });
      }

      match.status = req.query.status;
    }

    var total = await expoApps.countDocuments(match);

    var applications = await expoApps.aggregate([
      { $match: match },
      { $sort: { createdAt: -1 } },
      { $skip: (page - 1) * limit },
      { $limit: limit },

      {
        $lookup: {
          from: "users",
          localField: "userId",
          foreignField: "_id",
          as: "user"
        }
      },
      { $unwind: { path: "$user", preserveNullAndEmptyArrays: true } },

      {
        $lookup: {
          from: "expos",
          localField: "expoId",
          foreignField: "_id",
          as: "expo"
        }
      },
      { $unwind: { path: "$expo", preserveNullAndEmptyArrays: true } },

      {
        $project: {
          userId: 1,
          expoId: 1,
          boothId: 1,
          boothNumber: 1,
          companyName: 1,
          message: 1,
          status: 1,
          createdAt: 1,
          reviewedAt: 1,
          reviewedBy: 1,
          pass: 1,

          name: "$user.name",
          email: "$user.email",
          expoTitle: "$expo.title",
          startDate: "$expo.startDate",
          endDate: "$expo.endDate",
          location: "$expo.location",

          documents: {
            $map: {
              input: { $ifNull: ["$documents", []] },
              as: "d",
              in: {
                id: "$$d._id",
                originalName: "$$d.originalName",
                mime: "$$d.mime",
                size: "$$d.size",
                uploadedAt: "$$d.uploadedAt"
              }
            }
          }
        }
      }
    ]).toArray();

    return res.json({
      Page: page,
      Limit: limit,
      Total: total,
      Applications: applications
    });

  } catch (error) {
    return serverError(res, error);
  }
});


/* ============================================================
   LIST APPROVED APPLICATIONS
   ============================================================ */
// GET /organizer/approved-expo-applications

router.get("/approved-expo-applications", async function (req, res) {
  try {
    var page = Math.max(1, parseInt(req.query.page) || 1);
    var limit = Math.min(100, Math.max(1, parseInt(req.query.limit) || 20));

    var match = { status: "approved" };

    if (req.query.expoId) {
      if (!ObjectId.isValid(req.query.expoId)) {
        return res.status(400).json({
          Message: "Invalid Expo ID"
        });
      }

      match.expoId = new ObjectId(req.query.expoId);
    }

    var applications = await expoApps.aggregate([
      { $match: match },

      {
        $lookup: {
          from: "expos",
          localField: "expoId",
          foreignField: "_id",
          as: "expo"
        }
      },
      { $unwind: "$expo" },

      { $sort: { reviewedAt: -1 } },

      {
        $facet: {
          Data: [
            { $skip: (page - 1) * limit },
            { $limit: limit },

            {
              $lookup: {
                from: "users",
                localField: "userId",
                foreignField: "_id",
                as: "user"
              }
            },
            {
              $unwind: {
                path: "$user",
                preserveNullAndEmptyArrays: true
              }
            },

            {
              $project: {
                _id: 1,
                userId: 1,
                expoId: 1,
                companyName: 1,
                boothNumber: 1,
                status: 1,
                reviewedAt: 1,
                pass: { $ifNull: ["$pass", null] },
                name: "$user.name",
                email: "$user.email",
                expoTitle: "$expo.title",
                startDate: "$expo.startDate",
                endDate: "$expo.endDate",
                location: "$expo.location"
              }
            }
          ],

          Total: [
            { $count: "count" }
          ]
        }
      }
    ]).toArray();

    var result = applications[0];

    return res.json({
      Page: page,
      Limit: limit,
      Total: result.Total[0]?.count || 0,
      Applications: result.Data
    });

  } catch (error) {
    return serverError(res, error);
  }
});


/* ============================================================
   LIST REJECTED APPLICATIONS
  ============================================================ */

router.get("/rejected-expo-applications", async function (req, res) {
  try {
    var page = Math.max(1, parseInt(req.query.page) || 1);
    var limit = Math.min(100, Math.max(1, parseInt(req.query.limit) || 20));

    var match = { status: "rejected" };

    if (req.query.expoId) {
      if (!ObjectId.isValid(req.query.expoId)) {
        return res.status(400).json({ Message: "Invalid Expo ID" });
      }

      match.expoId = new ObjectId(req.query.expoId);
    }

    var total = await expoApps.countDocuments(match);

    var applications = await expoApps.aggregate([
      { $match: match },
      { $sort: { reviewedAt: -1 } },
      { $skip: (page - 1) * limit },
      { $limit: limit },

      {
        $lookup: {
          from: "users",
          localField: "userId",
          foreignField: "_id",
          as: "user"
        }
      },
      { $unwind: { path: "$user", preserveNullAndEmptyArrays: true } },

      {
        $lookup: {
          from: "expos",
          localField: "expoId",
          foreignField: "_id",
          as: "expo"
        }
      },
      { $unwind: { path: "$expo", preserveNullAndEmptyArrays: true } },

      {
        $project: {
          userId: 1,
          expoId: 1,
          boothNumber: 1,
          companyName: 1,
          status: 1,
          reviewedAt: 1,
          name: "$user.name",
          email: "$user.email",
          expoTitle: "$expo.title"
        }
      }
    ]).toArray();

    return res.json({
      Page: page,
      Limit: limit,
      Total: total,
      Applications: applications
    });

  } catch (error) {
    return serverError(res, error);
  }
});


/* ============================================================
    GET SINGLE APPLICATION DETAILS
   ============================================================ */

router.get("/expo-applications/:applicationId", async function (req, res) {
  try {
    var applicationId = req.params.applicationId;

    if (!ObjectId.isValid(applicationId)) {
      return res.status(400).json({ Message: "Invalid Application ID" });
    }

    var application = await expoApps.aggregate([
      {
        $match: {
          _id: new ObjectId(applicationId)
        }
      },
      {
        $lookup: {
          from: "users",
          localField: "userId",
          foreignField: "_id",
          as: "user"
        }
      },
      { $unwind: { path: "$user", preserveNullAndEmptyArrays: true } },
      {
        $lookup: {
          from: "expos",
          localField: "expoId",
          foreignField: "_id",
          as: "expo"
        }
      },
      { $unwind: { path: "$expo", preserveNullAndEmptyArrays: true } },
      {
        $project: {
          userId: 1,
          expoId: 1,
          boothId: 1,
          boothNumber: 1,
          companyName: 1,
          message: 1,
          status: 1,
          createdAt: 1,
          reviewedAt: 1,
          reviewedBy: 1,
          pass: 1,

          name: "$user.name",
          email: "$user.email",
          expoTitle: "$expo.title",
          startDate: "$expo.startDate",
          endDate: "$expo.endDate",
          location: "$expo.location",

          documents: {
            $map: {
              input: { $ifNull: ["$documents", []] },
              as: "d",
              in: {
                id: "$$d._id",
                originalName: "$$d.originalName",
                mime: "$$d.mime",
                size: "$$d.size",
                uploadedAt: "$$d.uploadedAt"
              }
            }
          }
        }
      }
    ]).toArray();

    if (application.length === 0) {
      return res.status(404).json({ Message: "Application not found" });
    }

    return res.json({
      Application: application[0]
    });

  } catch (error) {
    return serverError(res, error);
  }
});


/* ============================================================
   APPROVE EXPO APPLICATION
   ============================================================ */



// ============================================================
// APPROVE EXPO APPLICATION
// PUT /organizer/approve-expo-application/:applicationId
// ============================================================

router.put(
  "/approve-expo-application/:applicationId",
  auth("Organizer"),
  async function (req, res) {
    try {
      var applicationId = req.params.applicationId;

      if (!ObjectId.isValid(applicationId)) {
        return res.status(400).json({
          Message: "Invalid Application ID"
        });
      }

      var appId = new ObjectId(applicationId);

      // 1. Find pending application
      var application = await expoApps.findOne({
        _id: appId,
        status: "pending"
      });

      if (!application) {
        return res.status(404).json({
          Message: "Pending application not found"
        });
      }

      // 2. Find Expo
      var expo = await expos.findOne({
        _id: application.expoId
      });

      if (!expo) {
        return res.status(404).json({
          Message: "Expo not found"
        });
      }

      // 3. Find matching booth allocation
      var allocation = await expoBoothAllocations.findOne({
        _id: application.allocationId,
        expoId: application.expoId,
        boothId: application.boothId,
        status: "Pending",
        exhibitorId: application.userId
      });

      if (!allocation) {
        return res.status(409).json({
          Message: "Booth allocation not found or does not match application"
        });
      }

      var now = new Date();

      // 4. Generate Exhibitor Pass
      var passData = {
        passId: crypto.randomBytes(8).toString("hex").toUpperCase(),
        verificationToken: crypto.randomBytes(24).toString("hex"),

        applicationId: appId,
        userId: application.userId,
        expoId: application.expoId,
        boothId: application.boothId,
        allocationId: allocation._id,

        companyName: application.companyName,
        boothNumber: allocation.boothNumber,

        expoTitle: expo.title,
        startDate: expo.startDate,
        endDate: expo.endDate,
        location: expo.location,

        generatedAt: now
      };

      // 5. Update Booth Allocation
      var allocationResult = await expoBoothAllocations.updateOne(
        {
          _id: allocation._id,
          status: "Pending",
          exhibitorId: application.userId
        },
        {
          $set: {
            status: "Allocated",
            companyName: application.companyName,
            updatedAt: now
          }
        }
      );

      if (allocationResult.modifiedCount !== 1) {
        return res.status(409).json({
          Message: "Booth allocation could not be updated"
        });
      }

      // 6. Update Application
      var updateResult = await expoApps.updateOne(
        {
          _id: appId,
          status: "pending"
        },
        {
          $set: {
            status: "approved",
            pass: passData,
            reviewedBy: new ObjectId(req.user.id),
            reviewedAt: now,
            updatedAt: now
          }
        }
      );

      // 7. Rollback allocation if application update fails
      if (updateResult.modifiedCount !== 1) {
        await expoBoothAllocations.updateOne(
          {
            _id: allocation._id,
            status: "Allocated"
          },
          {
            $set: {
              status: "Pending",
              updatedAt: new Date()
            }
          }
        );

        return res.status(409).json({
          Message: "Application approval failed. Allocation restored."
        });
      }

      // 8. Get Exhibitor email
      var user = await users.findOne(
        { _id: application.userId },
        { projection: { email: 1 } }
      );

      // 9. Send approval email (if email service exists)
      if (user && user.email) {
        try {
          await safeEmail(
            user.email,
            "Expo Application Approved",
            "Your application for " + expo.title +
            " has been approved. Your booth number is " +
            allocation.boothNumber +
            ". Your pass ID is " + passData.passId
          );
        } catch (emailError) {
          console.error("Approval email error:", emailError);
        }
      }

      // 10. Success Response
      return res.status(200).json({
        Message: "Expo application approved successfully",
        Status: "approved",
        Application: {
          ApplicationId: appId,
          CompanyName: application.companyName,
          BoothNumber: allocation.boothNumber
        },
        Pass: passData
      });

    } catch (error) {
      console.error("Approve Expo Application Error:", error);
      return serverError(res, error);
    }
  }
);



/* ============================================================
    REJECT EXPO APPLICATION
   ============================================================ */

router.put("/reject-expo-application/:applicationId", async function (req, res) {
  try {
    var applicationId = req.params.applicationId;

    if (!ObjectId.isValid(applicationId)) {
      return res.status(400).json({ Message: "Invalid Application ID" });
    }

    var appId = new ObjectId(applicationId);

    var application = await expoApps.findOne({
      _id: appId,
      status: "pending"
    });

    if (!application) {
      return res.status(404).json({
        Message: "Pending application not found"
      });
    }

    var now = new Date();

    var updateResult = await expoApps.updateOne(
      {
        _id: appId,
        status: "pending"
      },
      {
        $set: {
          status: "rejected",
          reviewedBy: new ObjectId(req.user.id),
          reviewedAt: now,
          updatedAt: now
        },
        $unset: {
          pass: ""
        }
      }
    );

    if (updateResult.modifiedCount !== 1) {
      return res.status(409).json({
        Message: "Application was already reviewed"
      });
    }

    var allocationFilter = application.allocationId
      ? {
          _id: application.allocationId,
          status: "Pending"
        }
      : {
          expoId: application.expoId,
          boothId: application.boothId,
          status: "Pending"
        };

    await expoBoothAllocations.updateOne(
      allocationFilter,
      {
        $set: {
          status: "Available",
          exhibitorId: null,
          companyName: null,
          updatedAt: now
        }
      }
    );

    var result = await Promise.all([
      users.findOne(
        { _id: application.userId },
        { projection: { email: 1 } }
      ),
      expos.findOne(
        { _id: application.expoId },
        { projection: { title: 1 } }
      )
    ]);

    if (result[0] && result[0].email) {
      safeEmail(
        result[0].email,
        "Expo Application Rejected",
        "Your application for the expo \"" +
        (result[1] ? result[1].title : "") +
        "\" has been rejected."
      );
    }

    return res.json({
      Message: "Expo application rejected successfully",
      Status: "rejected"
    });

  } catch (error) {
    return serverError(res, error);
  }
});


/* ============================================================
   LIST APPLICATION DOCUMENTS
   ============================================================ */

router.get("/expo-applications-documents/:applicationId", async function (req, res) {
  try {
    var applicationId = req.params.applicationId;

    if (!ObjectId.isValid(applicationId)) {
      return res.status(400).json({ Message: "Invalid Application ID" });
    }

    var application = await expoApps.findOne(
      { _id: new ObjectId(applicationId) },
      { projection: { documents: 1 } }
    );

    if (!application) {
      return res.status(404).json({ Message: "Application not found" });
    }

    var documents = (application.documents || []).map(function (d) {
      return {
        DocumentId: d._id,
        OriginalName: d.originalName,
        Mime: d.mime,
        Size: d.size,
        UploadedAt: d.uploadedAt,
        DownloadURL:
          "/organizer/expo-applications/" +
          applicationId +
          "/documents/" +
          d._id
      };
    });

    return res.json({
      Total: documents.length,
      Documents: documents
    });

  } catch (error) {
    return serverError(res, error);
  }
});


/* ============================================================
   DOWNLOAD APPLICATION DOCUMENT FROM CLOUDINARY
   ============================================================ */

router.get("/expo-application/:applicationId/:docId", async function (req, res) {
  try {
    var applicationId = req.params.applicationId;
    var docId = req.params.docId;

    if (!ObjectId.isValid(applicationId) || !ObjectId.isValid(docId)) {
      return res.status(400).json({
        Message: "Invalid Application ID or Document ID"
      });
    }

    var application = await expoApps.findOne(
      { _id: new ObjectId(applicationId) },
      { projection: { documents: 1 } }
    );

    if (!application) {
      return res.status(404).json({
        Message: "Application not found"
      });
    }

    var document = (application.documents || []).find(function (d) {
      return String(d._id) === docId;
    });

    if (!document || !document.cloudinaryUrl) {
      return res.status(404).json({
        Message: "Document not found"
      });
    }

    var downloadUrl = document.cloudinaryUrl.replace(
      "/upload/",
      "/upload/fl_attachment/"
    );

    return res.json({
      Message: "Document found",
      PreviewURL: document.cloudinaryUrl,
      DownloadURL: downloadUrl
    });

  } catch (error) {
    return serverError(res, error);
  }
});



//  Remove Exhibitor From Expo

router.delete("/remove-expo-exhibitor/:expoid/:exhibitorId", withExpo, async function (req, res) {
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

// ==========================================
// FEEDBACK APIs
// ==========================================

// Purpose  : Feedback sent by Attendees and Exhibitors (?role=&page=&limit=).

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

// Purpose  : Support requests from users (?status=&page=&limit=).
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

// Purpose  : Sets a support request to open / in_progress / resolved.
router.put("/support-request-status/:supportId", validate(supportStatusSchema), async function (req, res) {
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

// ---------- GET ATTENDEE ANALYTICS ----------
// API Name : Get Attendee Analytics
// Purpose  : Returns overall attendee and registration statistics.
// Role     : Organizer / Admin

router.get("/attendee-analytics", async function (req, res) {
  try {
    var [
      totalAttendees,
      totalRegistrations,
      uniqueRegistered,
      totalSessionRegistrations
    ] = await Promise.all([
      users.countDocuments({ role: "Attendee" }),

      registrations.countDocuments({ sessionId: null }),

      registrations.distinct("userId", { sessionId: null }),

      registrations.countDocuments({ sessionId: { $ne: null } })
    ]);

    return res.json({
      TotalAttendees: totalAttendees,
      TotalExpoRegistrations: totalRegistrations,
      UniqueRegisteredAttendees: uniqueRegistered.length,
      TotalSessionRegistrations: totalSessionRegistrations
    });

  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- GET BOOTH ANALYTICS ----------
// API Name : Get Booth Analytics
// Purpose  : Returns overall booth allocation statistics.
// Role     : Organizer / Admin

router.get("/booth-analytics", async function (req, res) {
  try {
    var [
      totalBooths,
      allocatedBooths,
      availableBooths,
      totalExpos
    ] = await Promise.all([
      booths.countDocuments(),

      booths.countDocuments({
        exhibitorId: { $ne: null }
      }),

      booths.countDocuments({
        $or: [
          { exhibitorId: null },
          { exhibitorId: { $exists: false } }
        ]
      }),

      expos.countDocuments()
    ]);

    return res.json({
      TotalExpos: totalExpos,
      TotalBooths: totalBooths,
      AllocatedBooths: allocatedBooths,
      AvailableBooths: availableBooths
    });

  } catch (error) {
    return serverError(res, error);
  }
});

// ---------- GET SESSION ANALYTICS ----------
// API Name : Get Session Analytics
// Purpose  : Returns overall session and booking statistics.
// Role     : Organizer / Admin

router.get("/session-analytics", async function (req, res) {
  try {
    var [
      totalSessions,
      totalBookings,
      uniqueAttendees,
      sessionDetails
    ] = await Promise.all([
      sessions.countDocuments(),

      registrations.countDocuments({
        sessionId: { $ne: null }
      }),

      registrations.distinct("userId", {
        sessionId: { $ne: null }
      }),

      sessions.aggregate([
        {
          $lookup: {
            from: "registrations",
            localField: "_id",
            foreignField: "sessionId",
            as: "bookings"
          }
        },
        {
          $project: {
            title: 1,
            capacity: 1,
            startTime: 1,
            endTime: 1,
            TotalBookings: { $size: "$bookings" },
            AvailableSeats: {
              $max: [
                0,
                {
                  $subtract: [
                    { $ifNull: ["$capacity", 0] },
                    { $size: "$bookings" }
                  ]
                }
              ]
            }
          }
        },
        { $sort: { TotalBookings: -1 } }
      ]).toArray()
    ]);

    return res.json({
      TotalSessions: totalSessions,
      TotalSessionBookings: totalBookings,
      UniqueAttendees: uniqueAttendees.length,
      SessionDetails: sessionDetails
    });

  } catch (error) {
    return serverError(res, error);
  }
});

module.exports = router;

