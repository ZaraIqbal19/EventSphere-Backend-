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
var crypto = require("crypto");
var { auth } = require("../Authentication & Authorization/auth");
var multer = require("multer");
var cloudinary = require("cloudinary").v2;
require("dotenv").config();
var router = express.Router();
/* ================= CONFIG ================= */
cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET
});

var profileUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: function (req, file, cb) {
    var allowedTypes = ["image/jpeg", "image/png", "image/webp"];

    if (!allowedTypes.includes(file.mimetype)) {
      return cb(new Error("Only JPG, PNG and WEBP images are allowed"));
    }

    cb(null, true);
  }
});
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
var expoBoothAllocations = db.collection("expoBoothAllocations"); 
var supportRequests = db.collection("support_requests");
var ticketBookings = db.collection("ticket_bookings");
var demoPayments = db.collection("demo_payments");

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
  await ticketBookings.createIndex(
    { userId: 1, eventId: 1 },
    { unique: true, partialFilterExpression: { isActive: true } }
  );
  await ticketBookings.createIndex({ userId: 1, createdAt: -1 });
  await ticketBookings.createIndex({ "tickets.verificationToken": 1 }, { unique: true, sparse: true });
  await ticketBookings.createIndex({ "tickets.ticketId": 1 }, { unique: true, sparse: true });
  await ticketBookings.createIndex({ bookingReference: 1 }, { unique: true, sparse: true });
  await demoPayments.createIndex({ bookingId: 1 }, { unique: true });
  await demoPayments.createIndex({ transactionId: 1 }, { unique: true });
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
["expoId", "sessionId", "boothId", "exhibitorId", "messageId", "bookingId"].forEach(function (name) {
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
var requestError = function (status, message) {
  var error = new Error(message);
  error.status = status;
  return error;
};
var secureHex = function (bytes) { return crypto.randomBytes(bytes).toString("hex"); };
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

//Upload Profile Picture

router.post("/upload-profile-picture", function (req, res, next) {
  profileUpload.single("image")(req, res, function (error) {
    if (error) {
      return res.status(400).json({
        Message: error.message
      });
    }
    next();
  });
}, async function (req, res) {

  var uploadedImage = null;

  try {
    if (!req.file) {
      return res.status(400).json({
        Message: "Please select an image"
      });
    }

    var userId = new ObjectId(req.user.id);

    var user = await users.findOne({ _id: userId });

    if (!user) {
      return res.status(404).json({
        Message: "User not found"
      });
    }

    if (user.profilePicture && user.profilePicture.publicId) {
      return res.status(409).json({
        Message: "Profile picture already exists. Delete it before uploading another."
      });
    }

    // Upload to Cloudinary
    uploadedImage = await new Promise(function (resolve, reject) {
      var stream = cloudinary.uploader.upload_stream(
        {
          folder: "eventsphere/profile-pictures",
          resource_type: "image"
        },
        function (error, result) {
          if (error) return reject(error);
          resolve(result);
        }
      );

      stream.end(req.file.buffer);
    });

    // Save image in MongoDB
    await users.updateOne(
      { _id: userId },
      {
        $set: {
          profilePicture: {
            url: uploadedImage.secure_url,
            publicId: uploadedImage.public_id
          }
        }
      }
    );

    return res.status(201).json({
      Message: "Profile picture uploaded successfully",
      ProfilePicture: {
        url: uploadedImage.secure_url,
        publicId: uploadedImage.public_id
      }
    });

  } catch (error) {

    if (uploadedImage) {
      try {
        await cloudinary.uploader.destroy(uploadedImage.public_id);
      } catch (deleteError) {
        console.error("Cloudinary cleanup error:", deleteError);
      }
    }

    return serverError(res, error);
  }
});

//Update Profile Picture

router.put("/update-profile-picture", function (req, res, next) {
  profileUpload.single("image")(req, res, function (error) {
    if (error) {
      return res.status(400).json({ Message: error.message });
    }
    next();
  });
}, async function (req, res) {
  var uploadedImage = null;

  try {
    if (!req.file) {
      return res.status(400).json({ Message: "Please select an image" });
    }

    var userId = new ObjectId(req.user.id);
    var user = await users.findOne({ _id: userId });

    if (!user) {
      return res.status(404).json({ Message: "User not found" });
    }

    uploadedImage = await new Promise(function (resolve, reject) {
      var stream = cloudinary.uploader.upload_stream(
        { folder: "eventsphere/profile-pictures", resource_type: "image" },
        function (error, result) {
          if (error) return reject(error);
          resolve(result);
        }
      );

      stream.end(req.file.buffer);
    });

    await users.updateOne(
      { _id: userId },
      {
        $set: {
          profilePicture: {
            url: uploadedImage.secure_url,
            publicId: uploadedImage.public_id
          }
        }
      }
    );

    // Delete old image after successful database update
    if (user.profilePicture && user.profilePicture.publicId) {
      await cloudinary.uploader.destroy(user.profilePicture.publicId);
    }

    return res.status(200).json({
      Message: "Profile picture updated successfully",
      ProfilePicture: {
        url: uploadedImage.secure_url,
        publicId: uploadedImage.public_id
      }
    });

  } catch (error) {
    if (uploadedImage) {
      try {
        await cloudinary.uploader.destroy(uploadedImage.public_id);
      } catch (deleteError) {
        console.error(deleteError);
      }
    }

    return serverError(res, error);
  }
});

//Delete Profile Picture

router.delete("/delete-profile-picture", async function (req, res) {
  try {
    var userId = new ObjectId(req.user.id);

    var user = await users.findOne({ _id: userId });

    if (!user) {
      return res.status(404).json({ Message: "User not found" });
    }

    if (!user.profilePicture || !user.profilePicture.publicId) {
      return res.status(404).json({
        Message: "Profile picture not found"
      });
    }

    await cloudinary.uploader.destroy(user.profilePicture.publicId);

    await users.updateOne(
      { _id: userId },
      { $unset: { profilePicture: "" } }
    );

    return res.status(200).json({
      Message: "Profile picture deleted successfully"
    });

  } catch (error) {
    return serverError(res, error);
  }
});

//Activity Summary

router.get("/activity-summary", async function (req, res) {
  try {
    var userId = new ObjectId(req.user.id);

    var [
      expoRegistrations,
      sessionRegistrations,
      totalBookmarks,
      totalBoothVisits,
      totalFeedback,
      supportRequestsCount,
      unreadMessages
    ] = await Promise.all([
      registrations.countDocuments({
        userId: userId,
        sessionId: null
      }),

      registrations.countDocuments({
        userId: userId,
        sessionId: { $ne: null }
      }),

      bookmarks.countDocuments({ userId: userId }),

      boothVisits.countDocuments({ userId: userId }),

      feedback.countDocuments({ userId: userId }),

      supportRequests.countDocuments({ userId: userId }),

      messages.countDocuments({
        receiverId: userId,
        isRead: false
      })
    ]);

    return res.status(200).json({
      Message: "Activity summary fetched successfully",
      Summary: {
        ExpoRegistrations: expoRegistrations,
        SessionRegistrations: sessionRegistrations,
        Bookmarks: totalBookmarks,
        BoothVisits: totalBoothVisits,
        FeedbackSubmitted: totalFeedback,
        SupportRequests: supportRequestsCount,
        UnreadMessages: unreadMessages
      }
    });

  } catch (error) {
    return serverError(res, error);
  }
});

// ==========================================
// EXPO BROWSING & REGISTRATION APIs
// ==========================================

/* ================= EXPOS ================= */

var ticketBookingSchema = z.object({
  eventId: oidField,
  fullName: shortText(1, 100),
  email: z.string().trim().email().max(254),
  phone: z.string().trim().min(7).max(20).regex(/^\+?[0-9\s()\-]{7,20}$/),
  ticketTypeId: z.string().regex(/^[a-z0-9-]{1,60}$/),
  quantity: z.number().int().min(1).max(6)
}).strict();
var demoPaymentSchema = z.object({
  method: z.enum(["jazzcash", "easypaisa", "card", "bank-transfer"])
}).strict();
var defaultTicketTypes = function (expo) {
  return [
    { id: "general-admission", name: "General", price: Number(expo.ticketPrice ?? 1000), capacity: Number(expo.ticketCapacity ?? 5000), available: true, sold: 0 },
    { id: "standard", name: "Standard", price: Number(expo.standardTicketPrice ?? 2000), capacity: Number(expo.standardTicketCapacity ?? 2500), available: true, sold: 0 },
    { id: "vip", name: "VIP", price: Number(expo.vipTicketPrice ?? 5000), capacity: Number(expo.vipTicketCapacity ?? 500), available: true, sold: 0 },
    { id: "premium", name: "Premium", price: Number(expo.premiumTicketPrice ?? 8000), capacity: Number(expo.premiumTicketCapacity ?? 250), available: true, sold: 0 }
  ];
};
async function ensureTicketTypes(expo) {
  var current = Array.isArray(expo.ticketTypes) ? expo.ticketTypes : [];
  var configured = current.length ? current : defaultTicketTypes(expo);
  var normalized = configured.map(function (ticket) {
    return Object.assign({}, ticket, { sold: Number.isInteger(ticket.sold) && ticket.sold >= 0 ? ticket.sold : 0 });
  });
  var changed = !current.length || expo.currency !== "PKR" || normalized.some(function (ticket, index) {
    return ticket.sold !== current[index].sold;
  });
  if (!changed) return Object.assign({}, expo, { ticketTypes: normalized, currency: "PKR" });

  var filter = { _id: expo._id };
  filter.ticketTypes = current.length ? current : (expo.ticketTypes === undefined ? { $exists: false } : expo.ticketTypes);
  var update = await expos.updateOne(filter, { $set: { ticketTypes: normalized, currency: "PKR" } });
  if (update.matchedCount) return Object.assign({}, expo, { ticketTypes: normalized, currency: "PKR" });
  var latest = await expos.findOne({ _id: expo._id });
  if (!latest) throw requestError(404, "Expo not found");
  return ensureTicketTypes(latest);
}
var publicTicketBooking = function (booking) {
  if (!booking) return null;
  var result = Object.assign({}, booking, {
    id: String(booking._id),
    userId: String(booking.userId),
    eventId: String(booking.eventId),
    bookedAt: booking.bookedAt || booking.createdAt
  });
  delete result._id;
  if (result.paymentId) result.paymentId = String(result.paymentId);
  return result;
};
var paymentMethodLabels = {
  jazzcash: "JazzCash (Demo)",
  easypaisa: "EasyPaisa (Demo)",
  card: "Debit/Credit Card (Demo)",
  "bank-transfer": "Bank Transfer (Demo)"
};

router.get("/ticket-availability/:expoId", withExpo, async function (req, res) {
  try {
    var expo = await ensureTicketTypes(req.expo);
    var types = expo.ticketTypes.map(function (ticket) {
      return {
        ticketTypeId: ticket.id,
        name: ticket.name,
        price: Number(ticket.price),
        capacity: Number(ticket.capacity),
        available: Math.max(0, Number(ticket.capacity) - Number(ticket.sold || 0))
      };
    });
    return res.json({ currency: "PKR", ticketTypes: types });
  } catch (error) {
    if (error.status) return res.status(error.status).json({ Message: error.message });
    return serverError(res, error);
  }
});

router.post("/ticket-bookings", actionLimiter, async function (req, res) {
  try {
    var parsed = ticketBookingSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ Message: "Validation failed", Errors: parsed.error.issues.map(function (issue) { return issue.message; }) });
    }
    var input = parsed.data;
    var userId = me(req);
    var eventId = new ObjectId(input.eventId);
    var now = new Date();
    var event = await expos.findOne({ _id: eventId });
    if (!event) return res.status(404).json({ Message: "Expo not found" });
    if (event.status !== "published" || !event.endDate || new Date(event.endDate) <= now) {
      return res.status(409).json({ Message: "This event is not accepting ticket bookings." });
    }
    var user = await users.findOne({ _id: userId, role: "Attendee", status: "active" }, { projection: { _id: 1 } });
    if (!user) return res.status(401).json({ Message: "An active attendee account is required." });

    await ticketBookings.updateMany(
      { userId: userId, eventId: eventId, isActive: true, status: "Pending Payment", expiresAt: { $lte: now } },
      { $set: { isActive: false, status: "Expired", paymentStatus: "Expired before payment", updatedAt: now } }
    );
    event = await ensureTicketTypes(event);
    var ticket = event.ticketTypes.find(function (entry) {
      return entry.id === input.ticketTypeId && entry.available !== false;
    });
    if (!ticket) return res.status(400).json({ Message: "Choose an available ticket type." });
    var available = Number(ticket.capacity) - Number(ticket.sold || 0);
    if (input.quantity > available) return res.status(409).json({ Message: "There are not enough tickets available." });

    var booking = {
      userId: userId,
      eventId: eventId,
      fullName: input.fullName,
      email: input.email,
      phone: input.phone,
      eventTitle: event.title,
      eventDate: event.startDate,
      eventTime: event.startDate ? new Date(event.startDate).toISOString().slice(11, 16) : "",
      eventLocation: event.location || "",
      eventImage: event.image && event.image.url || "",
      ticketTypeId: ticket.id,
      ticketType: ticket.name,
      quantity: input.quantity,
      pricePerTicket: Number(ticket.price),
      totalAmount: Number(ticket.price) * input.quantity,
      currency: "PKR",
      status: "Pending Payment",
      paymentStatus: "Pending",
      paymentMethod: "",
      isDemoPayment: true,
      tickets: [],
      isActive: true,
      createdAt: now,
      expiresAt: new Date(now.getTime() + 15 * 60 * 1000),
      updatedAt: now
    };
    var inserted = await ticketBookings.insertOne(booking);
    booking._id = inserted.insertedId;
    return res.status(201).json({ Booking: publicTicketBooking(booking) });
  } catch (error) {
    if (error && error.code === 11000) return res.status(409).json({ Message: "You already have an active booking for this event." });
    if (error.status) return res.status(error.status).json({ Message: error.message });
    return serverError(res, error);
  }
});

router.get("/ticket-bookings", async function (req, res) {
  try {
    var list = await ticketBookings.find({ userId: me(req) }).sort({ createdAt: -1 }).limit(100).toArray();
    return res.json({ Bookings: list.map(publicTicketBooking) });
  } catch (error) {
    return serverError(res, error);
  }
});

router.get("/ticket-bookings/:bookingId", async function (req, res) {
  try {
    var booking = await ticketBookings.findOne({ _id: new ObjectId(req.params.bookingId), userId: me(req) });
    if (!booking) return res.status(404).json({ Message: "Booking not found" });
    return res.json({ Booking: publicTicketBooking(booking) });
  } catch (error) {
    return serverError(res, error);
  }
});

router.delete("/ticket-bookings/:bookingId", actionLimiter, async function (req, res) {
  try {
    var result = await ticketBookings.updateOne(
      { _id: new ObjectId(req.params.bookingId), userId: me(req), status: "Pending Payment", isActive: true },
      { $set: { status: "Cancelled", paymentStatus: "Not paid", isActive: false, updatedAt: new Date() } }
    );
    if (!result.matchedCount) return res.status(409).json({ Message: "Only an unpaid pending booking can be cancelled." });
    return res.json({ Message: "Booking cancelled" });
  } catch (error) {
    return serverError(res, error);
  }
});

router.post("/ticket-bookings/:bookingId/demo-payment", actionLimiter, async function (req, res) {
  var parsed = demoPaymentSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ Message: "Choose one of the listed demo payment methods." });
  }
  var session = mongoserver.startSession();
  var confirmedBooking = null;
  try {
    var expired = await ticketBookings.updateOne(
      {
        _id: new ObjectId(req.params.bookingId),
        userId: me(req),
        status: "Pending Payment",
        isActive: true,
        expiresAt: { $lte: new Date() }
      },
      { $set: { isActive: false, status: "Expired", paymentStatus: "Expired before payment", updatedAt: new Date() } }
    );
    if (expired.modifiedCount) return res.status(409).json({ Message: "This booking expired. Start a new ticket booking." });
    await session.withTransaction(async function () {
      var booking = await ticketBookings.findOne(
        { _id: new ObjectId(req.params.bookingId), userId: me(req) },
        { session: session }
      );
      if (!booking) throw requestError(404, "Booking not found");
      if (booking.status === "Confirmed" && booking.tickets && booking.tickets.length) {
        confirmedBooking = booking;
        return;
      }
      if (booking.status !== "Pending Payment" || !booking.isActive) throw requestError(409, "This booking cannot be paid.");
      if (booking.expiresAt && booking.expiresAt <= new Date()) throw requestError(409, "This booking expired. Start a new ticket booking.");

      var event = await expos.findOne({ _id: booking.eventId }, { session: session });
      if (!event || event.status !== "published" || !event.endDate || new Date(event.endDate) <= new Date()) {
        throw requestError(409, "This event is no longer accepting ticket bookings.");
      }
      var type = Array.isArray(event.ticketTypes) && event.ticketTypes.find(function (entry) {
        return entry.id === booking.ticketTypeId;
      });
      if (!type || type.available === false || Number(type.price) !== Number(booking.pricePerTicket)) {
        throw requestError(409, "Ticket pricing changed. Start a new booking to review the current price.");
      }
      var sold = Number(type.sold || 0);
      if (Number(type.capacity) - sold < Number(booking.quantity)) {
        throw requestError(409, "Ticket availability changed. No ticket was issued; choose another ticket type.");
      }
      var inventory = await expos.updateOne(
        {
          _id: event._id,
          ticketTypes: {
            $elemMatch: {
              id: type.id,
              sold: sold,
              capacity: { $gte: sold + Number(booking.quantity) },
              available: { $ne: false }
            }
          }
        },
        { $inc: { "ticketTypes.$.sold": Number(booking.quantity) } },
        { session: session }
      );
      if (!inventory.modifiedCount) throw requestError(409, "Ticket availability changed. No ticket was issued; choose another ticket type.");

      var transactionId = "ESD-" + secureHex(10).toUpperCase();
      var usedTicketIds = new Set();
      var tickets = Array.from({ length: Number(booking.quantity) }, function () {
        var ticketId;
        do {
          ticketId = "ES-" + secureHex(8).toUpperCase();
        } while (usedTicketIds.has(ticketId));
        usedTicketIds.add(ticketId);
        return {
          ticketId: ticketId,
          verificationToken: secureHex(32),
          checkedInAt: null
        };
      });
      var payment = {
        bookingId: booking._id,
        userId: booking.userId,
        eventId: booking.eventId,
        amount: booking.totalAmount,
        currency: "PKR",
        method: parsed.data.method,
        methodLabel: paymentMethodLabels[parsed.data.method],
        status: "Paid",
        transactionId: transactionId,
        isDemoPayment: true,
        createdAt: new Date()
      };
      var paymentResult = await demoPayments.insertOne(payment, { session: session });
      var bookingReference = "ESB-" + secureHex(8).toUpperCase();
      var update = await ticketBookings.updateOne(
        { _id: booking._id, status: "Pending Payment", isActive: true },
        {
          $set: {
            status: "Confirmed",
            paymentStatus: "Paid",
            paymentMethod: payment.methodLabel,
            paymentMethodId: payment.method,
            paymentId: paymentResult.insertedId,
            transactionId: transactionId,
            paymentVerifiedAt: payment.createdAt,
            bookingReference: bookingReference,
            tickets: tickets,
            ticketId: tickets[0].ticketId,
            updatedAt: payment.createdAt
          }
        },
        { session: session }
      );
      if (!update.modifiedCount) throw requestError(409, "This booking has already changed. Refresh your bookings.");
      confirmedBooking = Object.assign({}, booking, {
        status: "Confirmed",
        paymentStatus: "Paid",
        paymentMethod: payment.methodLabel,
        paymentMethodId: payment.method,
        paymentId: paymentResult.insertedId,
        transactionId: transactionId,
        paymentVerifiedAt: payment.createdAt,
        bookingReference: bookingReference,
        tickets: tickets,
        ticketId: tickets[0].ticketId,
        updatedAt: payment.createdAt
      });
    });
    return res.json({ Booking: publicTicketBooking(confirmedBooking) });
  } catch (error) {
    if (error.status) return res.status(error.status).json({ Message: error.message });
    return serverError(res, error);
  } finally {
    await session.endSession();
  }
});

// ---------- List expos (?when=upcoming|past|all&q=text&page=1&limit=20) ----------
// GET /attendee/expos
// API Name : List Expos
// Purpose  : Lists published / completed expos (?when=upcoming|past|all&q=&page=&limit=) and whether the Attendee is registered.
// Role     : Attendee (Bearer token)

router.get("/expos", async function (req, res) {
  try {
    var list = await expos.find({
      status: "published"
    }).toArray();

    return res.status(200).json({
      Total: list.length,
      Expos: list
    });

  } catch (error) {
    return serverError(res, error);
  }
});

router.get("/upcoming-expos", async function (req, res) {
  try {
    var list = await expos.find({
      status: "draft"
    }).toArray();

    return res.status(200).json({
      Total: list.length,
      Expos: list
    });

  } catch (error) {
    return serverError(res, error);
  }
});

// Purpose  : One expo with booth, exhibitor and session counts, registration status and whether registration is open.
router.get("/expos/:expoId", async function (req, res) {
  try {
    if (!ObjectId.isValid(req.params.expoId)) {
      return res.status(400).json({ Message: "Invalid Expo ID" });
    }

    var e = await expos.findOne({
      _id: new ObjectId(req.params.expoId)
    });

    if (!e) {
      return res.status(404).json({ Message: "Expo not found" });
    }

    var r = await Promise.all([
      booths.countDocuments({ expoId: e._id }),
      booths.countDocuments({ expoId: e._id, exhibitorId: { $ne: null } }),
      sessions.countDocuments({ expoId: e._id }),
      registrations.findOne({
        userId: me(req),
        expoId: e._id,
        sessionId: null
      })
    ]);

    return res.json({
      Expo: e,
      Booths: r[0],
      Exhibitors: r[1],
      Sessions: r[2],
      Registered: !!r[3],
      RegistrationOpen: expoOpen(e)
    });

  } catch (error) {
    return serverError(res, error);
  }
});

// Purpose  : Every booth with its position, status (taken / available) and exhibitor.

router.get("/expo-booths/:expoId", withExpo, async function (req, res) {
  try {

    // Get allocated booths for this Expo
    var allocations = await expoBoothAllocations.find({
      expoId: req.expo._id
    })
      .sort({ boothNumber: 1 })
      .limit(500)
      .toArray();

    // Get original booth details
    var list = [];

    for (var i = 0; i < allocations.length; i++) {

      var booth = await booths.findOne({
        _id: allocations[i].boothId
      });

      if (!booth) {
        continue;
      }

      list.push({
        id: allocations[i]._id,
        boothId: booth._id,
        boothNumber: allocations[i].boothNumber,
        floorId: allocations[i].floorId,

        size: booth.size,
        x: booth.x,
        y: booth.y,
        width: booth.width,
        height: booth.height,

        status: allocations[i].status,

        exhibitor: allocations[i].exhibitorId
          ? {
              id: allocations[i].exhibitorId,
              companyName: allocations[i].companyName
            }
          : null,

        title: (booth.display && booth.display.title) || null
      });
    }

    return res.json({
      Expo: {
        id: req.expo._id,
        title: req.expo.title
      },

      Booths: list
    });

  } catch (error) {
    return serverError(res, error);
  }
});

//Register For Expo

router.post("/register-expo/:expoId", actionLimiter, withExpo, async function (req, res) {
  try {
    if (!expoOpen(req.expo)) return res.status(409).json({ Message: "Registration is closed for this expo" });
    if (req.expo.registrationDeadline && req.expo.registrationDeadline < new Date()) return res.status(409).json({ Message: "The registration deadline has passed" });
    await registrations.insertOne({ userId: me(req), expoId: req.expo._id, sessionId: null, createdAt: new Date() });
    return res.status(201).json({ Message: "Registered for the expo" });
  } catch (error) {
    if (error && error.code === 11000) return res.status(409).json({ Message: "You are already registered for this expo" });
    return serverError(res, error);
  }
});

//  Purpose  : Expos the Attendee has registered for.
router.get("/my-expo-registrations", async function (req, res) {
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

//Delete Expo Registration
router.delete("/cancel-expo-registration/:expoId", actionLimiter, withExpo, async function (req, res) {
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

// Purpose  : Exhibitors in an expo, with booth number, category, description and up to 5 products. Supports search by exhibitor name, category or product name / category.

router.get("/expo-exhibitors/:expoId", withExpo, async function (req, res) {
    try {
        var q = parseQuery(exhibitorQuerySchema, req, res);
        if (!q) return;
        var and = [];
        if (q.category) and.push({ "profile.category": exactRx(q.category) });
        if (q.product) {
            var prx = containsRx(q.product);
            and.push({ $or: [{ "prods.name": prx }, { "prods.category": prx }] });
        }
        if (q.q) {
            var rx = containsRx(q.q);
            and.push({ $or: [{ companyName: rx }, { "profile.companyName": rx }, { "profile.description": rx }, { "profile.category": rx }, { "display.title": rx }, { "prods.name": rx }, { "prods.category": rx }, { "prods.description": rx }] });
        }
        var pipeline = [
            { $match: { expoId: req.expo._id, status: "Allocated" } },
            { $lookup: { from: "exhibitor_profiles", localField: "exhibitorId", foreignField: "userId", as: "profile" } },
            { $unwind: { path: "$profile", preserveNullAndEmptyArrays: true } },
            { $lookup: { from: "exhibitor_products", localField: "exhibitorId", foreignField: "userId", as: "prods" } }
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
                            boothId: 1, boothNumber: 1, floorId: 1, exhibitorId: 1,
                            companyName: { $ifNull: ["$profile.companyName", "$companyName"] },
                            category: "$profile.category",
                            description: { $substrCP: [{ $ifNull: ["$profile.description", ""] }, 0, 200] },
                            logoUrl: "$profile.logo.url", boothTitle: "$display.title",
                            products: { $slice: [{ $map: { input: "$prods", as: "p", in: { name: "$$p.name", type: "$$p.type" } } }, 5] }
                        }
                    }
                ]
            }
        });
        var r = await expoBoothAllocations.aggregate(pipeline).toArray();
        var total = r[0] && r[0].total[0] ? r[0].total[0].n : 0;
        return res.json({ Page: q.page, Limit: q.limit, Total: total, Exhibitors: r[0] ? r[0].items : [] });
    } catch (error) {
        return serverError(res, error);
    }
});

//Exhibitor Profile
router.get("/exhibitor-profile/:exhibitorId", async function (req, res) {
    try {
        var exId = new ObjectId(req.params.exhibitorId);
        var user = await users.findOne({ _id: exId, role: "Exhibitor", status: "active" }, { projection: { _id: 1 } });
        if (!user) return res.status(404).json({ Message: "Exhibitor not found" });
        var myBooths = await expoBoothAllocations.aggregate([
            { $match: { exhibitorId: exId, status: "Allocated" } },
            { $lookup: { from: "expos", localField: "expoId", foreignField: "_id", as: "expo" } },
            { $unwind: "$expo" },
            { $match: { "expo.status": { $in: VISIBLE } } },
            { $limit: 20 }
        ]).toArray();
        if (!myBooths.length) return res.status(404).json({ Message: "Exhibitor not found" });
        var r = await Promise.all([
            profiles.findOne({ userId: exId }),
            products.find({ userId: exId }).sort({ createdAt: -1 }).limit(50).toArray(),
            staff.find({ userId: exId }).project({ name: 1, position: 1 }).limit(20).toArray()
        ]);
        var p = r[0] || {};
        return res.json({
            Exhibitor: {
                id: exId, companyName: p.companyName || myBooths[0].companyName, description: p.description || "", category: p.category || "",
                website: p.website || "", logoUrl: p.logo ? p.logo.url : "", contactEmail: p.contactEmail || "", contactPhone: p.contactPhone || "", address: p.address || ""
            },
            Booths: myBooths.map(function (b) { return { id: b.boothId, expoId: b.expoId, expoTitle: b.expo.title, boothNumber: b.boothNumber, floorId: b.floorId, display: b.display || {} }; }),
            Products: r[1].map(function (x) { return { id: x._id, name: x.name, type: x.type, description: x.description, category: x.category, price: x.price }; }),
            Staff: r[2].map(function (x) { return { name: x.name, position: x.position }; })
        });
    } catch (error) {
        return serverError(res, error);
    }
});

// Get Booth Details
router.get("/booths/:boothId", async function (req, res) {
    try {
        var uid = me(req);
        var boothId = new ObjectId(req.params.boothId);
        var filter = { boothId: boothId, status: "Allocated" };
        if (ObjectId.isValid(req.query.expoId)) filter.expoId = new ObjectId(req.query.expoId);
        var allocation = await expoBoothAllocations.find(filter).sort({ assignedAt: -1 }).limit(1).next();
        var expo = allocation ? await expos.findOne({ _id: allocation.expoId, status: { $in: VISIBLE } }) : null;
        var booth = expo ? await booths.findOne({ _id: boothId }) : null;
        if (!booth) return res.status(404).json({ Message: "Booth not found" });

        try { // a counting problem must never break the page
            var since = new Date(Date.now() - VISIT_GAP_MIN * 60 * 1000);
            var recent = await boothVisits.findOne({ userId: uid, boothId: boothId, createdAt: { $gt: since } }, { projection: { _id: 1 } });
            if (!recent) await boothVisits.insertOne({ userId: uid, expoId: expo._id, boothId: boothId, createdAt: new Date() });
        } catch (e) { console.error("Booth visit not saved:", e); }

        var r = await Promise.all([
            profiles.findOne({ userId: allocation.exhibitorId }),
            products.find({ userId: allocation.exhibitorId }).sort({ createdAt: -1 }).limit(20).toArray(),
            staff.find({ userId: allocation.exhibitorId, $or: [{ boothId: boothId }, { boothId: null }] }).project({ name: 1, position: 1 }).limit(20).toArray(),
            db.collection("floors").findOne({ _id: booth.floorId })
        ]);
        var p = r[0] || {};
        return res.json({
            Booth: { id: booth._id, boothNumber: booth.boothNumber, size: booth.size, floorName: r[3] ? r[3].floorName : null, floorImage: r[3] && r[3].image ? r[3].image.url : null, display: allocation.display || {} },
            Expo: { id: expo._id, title: expo.title },
            Exhibitor: { id: allocation.exhibitorId, companyName: p.companyName || allocation.companyName, category: p.category || "", logoUrl: p.logo ? p.logo.url : "", website: p.website || "" },
            Products: r[1].map(function (x) { return { id: x._id, name: x.name, type: x.type, description: x.description, price: x.price }; }),
            Staff: r[2].map(function (x) { return { name: x.name, position: x.position }; })
        });
    } catch (error) {
        return serverError(res, error);
    }
});

// Purpose  : Sessions of an expo (?from=&to=&topic=&q=&page=&limit=) with registered / bookmarked flags and seats left.

router.get("/expo-sessions/:expoId", withExpo, async function (req, res) {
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

// Purpose  : One session with seats left and the Attendee's registered / bookmarked flags.
router.get("/expo-session-details/:sessionId", async function (req, res) {
  try {
    var ctx = await loadSession(req, res);
    if (!ctx) return;
    var list = await decorate(me(req), [ctx.session]);
    return res.json({ Session: list[0], RegistrationOpen: expoOpen(ctx.expo) });
  } catch (error) {
    return serverError(res, error);
  }
});

//Purpose  : Bookmarks a session.

router.post("/bookmark-sessions/:sessionId", actionLimiter, async function (req, res) {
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

//Get Bookmarked Sessions

router.get("/bookmarked-sessions", async function (req, res) {
  try {
    var uid = me(req);
    var bookmarkedSessions = await bookmarks.find({ userId: uid }).toArray();
    var sessionIds = bookmarkedSessions.map(b => b.sessionId);
    if (!sessionIds.length) return res.json({ Sessions: [] });
    var list = await sessions.find({ _id: { $in: sessionIds } }).toArray();
    return res.json({ Sessions: await decorate(uid, list) });
  } catch (error) {
    return serverError(res, error);
  }
});

// Purpose  : Removes a session bookmark.
router.delete("/remove-bookmark-session/:sessionId", actionLimiter, async function (req, res) {
  try {
    var del = await bookmarks.deleteOne({ userId: me(req), sessionId: new ObjectId(req.params.sessionId) });
    if (del.deletedCount !== 1) return res.status(404).json({ Message: "Bookmark not found" });
    return res.json({ Message: "Bookmark removed" });
  } catch (error) {
    return serverError(res, error);
  }
});

// Purpose  : Registers for a session (also registers for its expo). Fails if the session is full or ended; warns on time overlap.
router.post("/register-session/:sessionId", actionLimiter, async function (req, res) {
  try {
    var ctx = await loadSession(req, res);
    if (!ctx) return;
    var s = ctx.session;
    var uid = me(req);
    if (!expoOpen(ctx.expo)) return res.status(409).json({ Message: "Registration is closed for this expo" });
    if (s.status === "cancelled") return res.status(409).json({ Message: "This session was cancelled" });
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

// Get My Session Registrations

router.get("/my-session-registrations", async function (req, res) {
  try {
    var uid = me(req);
    var registrations = await sessions.find({ userId: uid }).toArray();
    return res.json({ Registrations: registrations });
  } catch (error) {
    return serverError(res, error);
  }
});

// Purpose  : Sends a message to the organizers (no toUserId) or to an exhibitor of a published expo.
router.post("/send-message", messageLimiter, validate(messageSchema), async function (req, res) {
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
    await notify(to || await organizerIds(), "new_message", "New message", req.body.subject, { messageId: r.insertedId });
    return res.status(201).json({ Message: "Message sent", MessageId: r.insertedId });
  } catch (error) {
    return serverError(res, error);
  }
});

// Purpose  : Inbox or sent messages (?box=inbox|sent&page=&limit=) with the unread count.
router.get("/get-messages", async function (req, res) {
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

// ---------- SUBMIT FEEDBACK ----------
// POST /attendee/feedback
// API Name : Submit Feedback
// Purpose  : Allows an attendee to submit feedback for an expo.
// Role     : Attendee (Bearer token)

router.post("/submit-feedback", async function (req, res) {
  try {
    var uid = new ObjectId(req.user.id);

    var { expoId, rating, comment } = req.body;

    if (!ObjectId.isValid(expoId)) {
      return res.status(400).json({
        Message: "Invalid Expo ID"
      });
    }

    if (
      !Number.isInteger(rating) ||
      rating < 1 ||
      rating > 5
    ) {
      return res.status(400).json({
        Message: "Rating must be between 1 and 5"
      });
    }

    if (
      typeof comment !== "string" ||
      !comment.trim()
    ) {
      return res.status(400).json({
        Message: "Feedback comment is required"
      });
    }

    if (comment.trim().length > 1000) {
      return res.status(400).json({
        Message: "Feedback cannot exceed 1000 characters"
      });
    }

    var expo = await expos.findOne({
      _id: new ObjectId(expoId),
      status: "completed"
    });

    if (!expo) {
      return res.status(404).json({
        Message: "Completed expo not found"
      });
    }

    var existing = await feedbacks.findOne({
      userId: uid,
      expoId: new ObjectId(expoId)
    });

    if (existing) {
      return res.status(409).json({
        Message: "Feedback already submitted"
      });
    }

    await feedbacks.insertOne({
      userId: uid,
      expoId: new ObjectId(expoId),
      rating: rating,
      comment: comment.trim(),
      createdAt: new Date()
    });

    return res.status(201).json({
      Message: "Feedback submitted successfully"
    });

  } catch (error) {
    return serverError(res, error);
  }
});

module.exports = router;
