// ============================================================
// Exhibitor.js - EXHIBITOR PANEL (mounted at /exhibitor)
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
var cloudinary = require("cloudinary").v2;

require("dotenv").config();

var router = express.Router();

cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET,
});

/* ================= CONFIG ================= */

var MAX_BOOTHS_PER_EXPO = 500;
var MAX_BOOTHS_PER_EXHIBITOR = 1;
var MAX_PRODUCTS = 50;
var MAX_STAFF = 20;
var MAX_DOCS_PER_APPLICATION = 5;
var MAX_FILE_BYTES = 5 * 1024 * 1024;
var OID_RE = /^[0-9a-fA-F]{24}$/;

var UPLOAD_DIR = path.join(
  __dirname,
  "..",
  "uploads",
  "exhibitor-docs"
);

fs.mkdirSync(UPLOAD_DIR, { recursive: true });

/* ================= DATABASE ================= */

var mongoserver = new MongoClient(process.env.MONGO_URL, {
  maxPoolSize: 20
});

var db = mongoserver.db(
  process.env.DATABASE_NAME || "EventSphereManagement"
);

var users = db.collection("users");
var exhibitorReqs = db.collection("exhibitor_requests");

var expos = db.collection("expos");
var booths = db.collection("booths");
var expoApps = db.collection("expo_applications");
var expoBoothAllocations = db.collection("expo_booth_allocations");
var profiles = db.collection("exhibitor_profiles");
var products = db.collection("exhibitor_products");
var staff = db.collection("booth_staff");
var messages = db.collection("messages");

/* ================= DATABASE READY ================= */

var ready = (async function () {
  await mongoserver.connect();

  await expoApps.createIndex(
    { userId: 1, expoId: 1 },
    { unique: true }
  );

  await expoApps.createIndex({
    expoId: 1,
    status: 1,
    createdAt: -1
  });

  await profiles.createIndex(
    { userId: 1 },
    { unique: true }
  );

  await products.createIndex({
    userId: 1,
    createdAt: -1
  });

  await staff.createIndex({
    userId: 1,
    createdAt: -1
  });

  await booths.createIndex({ exhibitorId: 1 });

  await messages.createIndex({
    toUserId: 1,
    createdAt: -1
  });

  await messages.createIndex({
    fromUserId: 1,
    createdAt: -1
  });
})();

ready.catch(function (e) {
  console.error("Exhibitor DB init failed:", e);
  process.exit(1);
});

router.use(async function (req, res, next) {
  try {
    await ready;
    next();
  } catch (e) {
    res.status(503).json({
      Message: "Service unavailable"
    });
  }
});

/* ================= SECURITY ================= */

var limiter = function (minutes, max) {
  return rateLimit({
    windowMs: minutes * 60 * 1000,
    max: max,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      Message: "Too many requests, please try again later"
    }
  });
};

router.use(limiter(15, 600));
router.use(auth("Exhibitor"));

var uploadLimiter = limiter(60, 20);
var messageLimiter = limiter(60, 30);

/* ================= URL ID VALIDATION ================= */

[
  "expoId",
  "boothId",
  "applicationId",
  "productId",
  "staffId",
  "messageId"
].forEach(function (name) {
  router.param(name, function (req, res, next, val) {
    if (!OID_RE.test(val)) {
      return res.status(400).json({
        Message: "Invalid id"
      });
    }

    next();
  });
});

/* ================= HELPERS ================= */

var serverError = function (res, error) {
  console.error(error);

  return res.status(500).json({
    Message: "Something went wrong"
  });
};

var unwrap = function (r) {
  return r && (r.value !== undefined ? r.value : r);
};

var me = function (req) {
  return new ObjectId(req.user.id);
};

function defined(obj) {
  var out = {};

  Object.keys(obj).forEach(function (k) {
    if (obj[k] !== undefined) {
      out[k] = obj[k];
    }
  });

  return out;
}

async function companyNameOf(userId) {
  var p = await profiles.findOne(
    { userId: userId },
    { projection: { companyName: 1 } }
  );

  if (p && p.companyName) {
    return p.companyName;
  }

  var r = await exhibitorReqs.findOne(
    {
      userId: userId,
      status: "approved"
    },
    {
      sort: { createdAt: -1 },
      projection: { companyName: 1 }
    }
  );

  if (r && r.companyName) {
    return r.companyName;
  }

  var u = await users.findOne(
    { _id: userId },
    { projection: { companyName: 1 } }
  );

  return (u && u.companyName) || null;
}

/* ================= VALIDATION HELPERS ================= */

var validate = function (schema) {
  return function (req, res, next) {
    var r = schema.safeParse(req.body);

    if (!r.success) {
      return res.status(400).json({
        Message: "Validation failed",
        Errors: r.error.issues.map(function (i) {
          return i.message;
        })
      });
    }

    req.body = r.data;
    next();
  };
};

var nonEmpty = function (d) {
  return Object.keys(defined(d)).length > 0;
};

var noTags = function (v) {
  return !/[<>]/.test(v);
};

var tagMsg = "Characters < and > are not allowed";

var shortText = function (min, max) {
  return z.string()
    .trim()
    .min(min)
    .max(max)
    .refine(noTags, tagMsg);
};

var textBlock = function (max) {
  return z.string()
    .trim()
    .max(max)
    .refine(noTags, tagMsg);
};

var emailField = z.string()
  .trim()
  .toLowerCase()
  .email()
  .max(100);

var phoneField = z.string()
  .trim()
  .regex(/^[+0-9 ()-]{7,20}$/, "Invalid phone number");

var linkField = z.string()
  .trim()
  .max(300)
  .refine(function (v) {
    return /^https?:\/\/[^\s<>"']+$/i.test(v);
  }, "Must be a valid http(s) link");

var oidField = z.string()
  .regex(OID_RE, "Invalid id");

/* ================= PROFILE VALIDATION ================= */

// Add Company Details
var addCompanyDetailsSchema = z.object({
  description: textBlock(2000)
    .min(10, "Description must contain at least 10 characters"),

  category: shortText(2, 60),

  website: z.union([
    linkField,
    z.literal("")
  ]).optional().default(""),

  contactEmail: emailField,
  contactPhone: phoneField,
  address: shortText(2, 200)
}).strict();

// Update Company Profile
var updateCompanyProfileSchema = z.object({
  companyName: shortText(2, 100).optional(),

  description: textBlock(2000)
    .min(10, "Description must contain at least 10 characters")
    .optional(),

  category: shortText(2, 60).optional(),

  website: z.union([
    linkField,
    z.literal("")
  ]).optional(),

  contactEmail: emailField.optional(),
  contactPhone: phoneField.optional(),
  address: shortText(2, 200).optional()
}).strict().refine(nonEmpty, {
  message: "Send at least one field to update"
});

// Update Personal Profile
var updateMyProfileSchema = z.object({
  name: shortText(2, 100)
}).strict();

/* ================= OTHER VALIDATION SCHEMAS ================= */

var applySchema = z.object({
  expoId: oidField,
  message: textBlock(1000).optional()
}).strict();

var boothInfoSchema = z.object({
  title: shortText(2, 100),
  description: textBlock(1000),
  website: linkField,
  contactEmail: emailField
}).partial().strict().refine(nonEmpty, {
  message: "Nothing to update"
});

var productBase = z.object({
  name: shortText(2, 100),
  type: z.enum(["product", "service"]),
  description: textBlock(1000),
  category: shortText(2, 60),
  price: z.number().min(0).max(1000000000).nullable()
});

var createProductSchema = productBase
  .partial({
    description: true,
    category: true,
    price: true
  })
  .strict();

var updateProductSchema = productBase
  .partial()
  .strict()
  .refine(nonEmpty, {
    message: "Nothing to update"
  });

var staffBase = z.object({
  name: shortText(2, 100),
  position: shortText(2, 100),
  email: emailField,
  phone: phoneField,
  boothId: oidField.nullable()
});

var createStaffSchema = staffBase
  .partial({
    position: true,
    email: true,
    phone: true,
    boothId: true
  })
  .strict();

var updateStaffSchema = staffBase
  .partial()
  .strict()
  .refine(nonEmpty, {
    message: "Nothing to update"
  });

var messageSchema = z.object({
  toUserId: oidField.nullable().optional(),
  subject: shortText(2, 150),
  body: z.string()
    .trim()
    .min(1)
    .max(5000)
    .refine(noTags, tagMsg)
}).strict();

var pageFields = {
  page: z.coerce.number()
    .int()
    .min(1)
    .max(100000)
    .default(1),

  limit: z.coerce.number()
    .int()
    .min(1)
    .max(50)
    .default(20)
};

var applicationQuerySchema = z.object(
  Object.assign({}, pageFields, {
    status: z.enum([
      "pending",
      "approved",
      "rejected"
    ]).optional()
  })
);

var messageQuerySchema = z.object(
  Object.assign({}, pageFields, {
    box: z.enum(["inbox", "sent"]).default("inbox")
  })
);

var neighborQuerySchema = z.object({
  expoId: oidField.optional()
});

function parseQuery(schema, req, res) {
  var q = schema.safeParse(req.query);

  if (!q.success) {
    res.status(400).json({
      Message: "Invalid query",
      Errors: q.error.issues.map(function (i) {
        return i.message;
      })
    });

    return null;
  }

  return q.data;
}

/* ============================================================
   EXHIBITOR PROFILE MANAGEMENT APIs
   ============================================================ */

/* ---------- ADD COMPANY DETAILS ---------- */

router.post(
  "/company-details",
  validate(addCompanyDetailsSchema),
  async function (req, res) {
    try {
      var uid = me(req);

      var existing = await profiles.findOne({
        userId: uid
      });

      if (existing) {
        return res.status(409).json({
          Message: "Company details already exist. Use update API."
        });
      }

      var companyName = await companyNameOf(uid);

      if (!companyName) {
        return res.status(400).json({
          Message: "Company name not found in your approved Exhibitor request"
        });
      }

      var now = new Date();

      var doc = {
        userId: uid,
        companyName: companyName,
        description: req.body.description,
        category: req.body.category,
        website: req.body.website || "",
        contactEmail: req.body.contactEmail,
        contactPhone: req.body.contactPhone,
        address: req.body.address,
        logo: null,
        createdAt: now,
        updatedAt: now
      };

      var result = await profiles.insertOne(doc);
      doc._id = result.insertedId;

      return res.status(201).json({
        Message: "Company details added successfully",
        Profile: doc
      });

    } catch (error) {
      if (error && error.code === 11000) {
        return res.status(409).json({
          Message: "Company profile already exists"
        });
      }

      return serverError(res, error);
    }
  }
);

// GET MY COMPANY PROFILE
router.get("/company-profile", async function (req, res) {
  try {
    var userId = me(req);

    var profile = await profiles.findOne({ userId: userId });

    if (!profile) {
      return res.status(404).json({
        Message: "Company profile not found"
      });
    }

    return res.status(200).json({
      Message: "Company profile fetched successfully",
      Profile: profile
    });

  } catch (error) {
    return serverError(res, error);
  }
});

/* ---------- UPDATE COMPANY PROFILE ---------- */

router.put(
  "/company-profile-update",
  validate(updateCompanyProfileSchema),
  async function (req, res) {
    try {
      var uid = me(req);
      var d = defined(req.body);

      var existing = await profiles.findOne({
        userId: uid
      });

      if (!existing) {
        return res.status(404).json({
          Message: "Company profile not found. Add company details first."
        });
      }

      var now = new Date();

      var doc = unwrap(await profiles.findOneAndUpdate(
        { userId: uid },
        {
          $set: Object.assign({}, d, {
            updatedAt: now
          })
        },
        { returnDocument: "after" }
      ));

      if (d.companyName) {
        await booths.updateMany(
          { exhibitorId: uid },
          {
            $set: {
              companyName: d.companyName
            }
          }
        );

        await expoApps.updateMany(
          { userId: uid },
          {
            $set: {
              companyName: d.companyName
            }
          }
        );
      }

      return res.json({
        Message: "Company profile updated successfully",
        Profile: doc
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);


/* ---------- UPLOAD COMPANY LOGO ---------- */

router.post(
  "/add-company-logo",
  uploadLimiter,
  multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: 5 * 1024 * 1024,
      files: 1
    }
  }).single("logo"),
  async function (req, res) {
    var uploaded = null;

    try {
      if (!req.file) {
        return res.status(400).json({
          Message: "Please select a company logo"
        });
      }

      var buffer = req.file.buffer;

      // Validate actual image file type
      var isJPG =
        buffer.length >= 3 &&
        buffer[0] === 0xff &&
        buffer[1] === 0xd8 &&
        buffer[2] === 0xff;

      var isPNG =
        buffer.length >= 8 &&
        buffer.slice(0, 8).equals(
          Buffer.from([
            0x89, 0x50, 0x4e, 0x47,
            0x0d, 0x0a, 0x1a, 0x0a
          ])
        );

      var isWEBP =
        buffer.length >= 12 &&
        buffer.toString("ascii", 0, 4) === "RIFF" &&
        buffer.toString("ascii", 8, 12) === "WEBP";

      if (!isJPG && !isPNG && !isWEBP) {
        return res.status(400).json({
          Message: "Only JPG, PNG and WEBP images are allowed"
        });
      }

      var uid = me(req);

      var profile = await profiles.findOne({
        userId: uid
      });

      if (!profile) {
        return res.status(404).json({
          Message: "Add company details before uploading a logo"
        });
      }

      // Upload directly to Cloudinary
      uploaded = await new Promise(function (resolve, reject) {
        var stream = cloudinary.uploader.upload_stream(
          {
            folder: "eventsphere/exhibitor-logos",
            resource_type: "image"
          },
          function (error, result) {
            if (error) return reject(error);
            resolve(result);
          }
        );

        stream.end(buffer);
      });

      var oldLogo = profile.logo;

      var updated = unwrap(await profiles.findOneAndUpdate(
        { userId: uid },
        {
          $set: {
            logo: {
              url: uploaded.secure_url,
              publicId: uploaded.public_id
            },
            updatedAt: new Date()
          }
        },
        { returnDocument: "after" }
      ));

      // Delete previous logo
      if (oldLogo && oldLogo.publicId) {
        await cloudinary.uploader.destroy(oldLogo.publicId)
          .catch(function (error) {
            console.error("Old logo deletion failed:", error);
          });
      }

      return res.json({
        Message: "Company logo uploaded successfully",
        Logo: updated.logo
      });

    } catch (error) {
      if (uploaded && uploaded.public_id) {
        await cloudinary.uploader.destroy(uploaded.public_id)
          .catch(function () {});
      }

      return serverError(res, error);
    }
  }
);

/* ---------- DELETE COMPANY LOGO ---------- */

router.delete(
  "/delete-company-logo",
  async function (req, res) {
    try {
      var uid = me(req);

      var profile = await profiles.findOne({
        userId: uid
      });

      if (!profile) {
        return res.status(404).json({
          Message: "Company profile not found"
        });
      }

      if (!profile.logo || !profile.logo.publicId) {
        return res.status(404).json({
          Message: "Company logo not found"
        });
      }

      await cloudinary.uploader.destroy(
        profile.logo.publicId
      );

      await profiles.updateOne(
        { userId: uid },
        {
          $unset: {
            logo: ""
          },
          $set: {
            updatedAt: new Date()
          }
        }
      );

      return res.json({
        Message: "Company logo deleted successfully"
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

/* ---------- GET PROFILE COMPLETION ---------- */


router.get(
  "/profile-completion-record",
  async function (req, res) {
    try {
      var uid = me(req);

      var profile = await profiles.findOne({
        userId: uid
      });

      var companyName = await companyNameOf(uid);

      if (!profile) {
        return res.json({
          CompletionPercentage: 0,
          CompletedFields: [],
          MissingFields: [
            "companyName",
            "description",
            "category",
            "contactEmail",
            "contactPhone",
            "address",
            "logo"
          ],
          IsComplete: false
        });
      }

      var requiredFields = [
        {
          key: "companyName",
          value: companyName
        },
        {
          key: "description",
          value: profile.description
        },
        {
          key: "category",
          value: profile.category
        },
        {
          key: "contactEmail",
          value: profile.contactEmail
        },
        {
          key: "contactPhone",
          value: profile.contactPhone
        },
        {
          key: "address",
          value: profile.address
        },
        {
          key: "logo",
          value: profile.logo && profile.logo.url
        }
      ];

      var completedFields = [];
      var missingFields = [];

      requiredFields.forEach(function (field) {
        if (
          field.value !== undefined &&
          field.value !== null &&
          String(field.value).trim() !== ""
        ) {
          completedFields.push(field.key);
        } else {
          missingFields.push(field.key);
        }
      });

      var percentage = Math.round(
        (completedFields.length / requiredFields.length) * 100
      );

      return res.json({
        CompletionPercentage: percentage,
        CompletedFields: completedFields,
        MissingFields: missingFields,
        IsComplete: missingFields.length === 0
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);


/* ================= EXHIBITOR EXPO APIs ================= */

/* ---------- Common document view ---------- */


var docView = function (d) {
  return {
    id: d._id,
    originalName: d.originalName,
    cloudinaryUrl: d.cloudinaryUrl,
    mime: d.mime,
    size: d.size,
    uploadedAt: d.uploadedAt
  };
};


/* ----------  Get all expos ---------- */

router.get("/expos", async function (req, res) {
  try {
    var page = Math.max(1, Number(req.query.page) || 1);
    var limit = Math.min(100, Math.max(1, Number(req.query.limit) || 10));

    var total = await expos.countDocuments({});
    var list = await expos.find({})
      .sort({ createdAt: -1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .toArray();

    return res.json({ Page: page, Limit: limit, Total: total, Expos: list });
  } catch (error) {
    return serverError(res, error);
  }
});

/* ---------- published expos ---------- */

router.get("/published-expos", async function (req, res) {
  try {
    var page = Math.max(1, Number(req.query.page) || 1);
    var limit = Math.min(100, Math.max(1, Number(req.query.limit) || 10));
    var match = { status: "published" };

    var total = await expos.countDocuments(match);
    var list = await expos.find(match)
      .sort({ createdAt: -1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .toArray();

    return res.json({ Page: page, Limit: limit, Total: total, Expos: list });
  } catch (error) {
    return serverError(res, error);
  }
});

/* ---------- Get draft expos ---------- */

router.get("/draft-expos", async function (req, res) {
  try {
    var page = Math.max(1, Number(req.query.page) || 1);
    var limit = Math.min(100, Math.max(1, Number(req.query.limit) || 10));
    var match = { status: "draft" };

    var total = await expos.countDocuments(match);
    var list = await expos.find(match)
      .sort({ createdAt: -1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .toArray();

    return res.json({ Page: page, Limit: limit, Total: total, Expos: list });
  } catch (error) {
    return serverError(res, error);
  }
});

/* ---------- Get expo details ---------- */

router.get("/expo-details/:id", async function (req, res) {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ Message: "Invalid Expo ID" });
    }

    var expo = await expos.findOne({
      _id: new ObjectId(req.params.id)
    });

    if (!expo) {
      return res.status(404).json({ Message: "Expo not found" });
    }

    return res.json({ Expo: expo });
  } catch (error) {
    return serverError(res, error);
  }
});

/* ---------- Get available booths of an expo ---------- */

router.get("/expo-details/:id/available-booths", async function (req, res) {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ Message: "Invalid Expo ID" });
    }

    var expoId = new ObjectId(req.params.id);

    var expo = await expos.findOne({ _id: expoId });

    if (!expo) {
      return res.status(404).json({ Message: "Expo not found" });
    }

    var list = await expoBoothAllocations.find({
      expoId: expoId,
      status: "Available"
    }).toArray();

    return res.json({
      ExpoId: expoId,
      TotalAvailableBooths: list.length,
      Booths: list
    });
  } catch (error) {
    return serverError(res, error);
  }
});

/* ----------  Apply for an expo ---------- */

router.post("/apply-expo", async function (req, res) {
  try {
    var uid = me(req);
    var expoId = req.body.expoId;
    var boothId = req.body.boothId;

    if (!ObjectId.isValid(expoId) || !ObjectId.isValid(boothId)) {
      return res.status(400).json({
        Message: "Valid Expo ID and Booth ID are required"
      });
    }

    var expo = await expos.findOne({
      _id: new ObjectId(expoId),
      status: "published"
    });

    if (!expo) {
      return res.status(404).json({
        Message: "Published Expo not found"
      });
    }

    if (new Date(expo.endDate) <= new Date()) {
      return res.status(400).json({
        Message: "This Expo has already ended"
      });
    }

    var allocation = await expoBoothAllocations.findOne({
      expoId: expo._id,
      boothId: new ObjectId(boothId),
      status: "Available"
    });

    if (!allocation) {
      return res.status(409).json({
        Message: "This booth is not available"
      });
    }

    var company = await companyNameOf(uid);

    if (!company) {
      return res.status(400).json({
        Message: "Company name not found"
      });
    }

    var existing = await expoApps.findOne({
      userId: uid,
      expoId: expo._id
    });

    if (existing) {
      return res.status(409).json({
        Message: "You already applied for this Expo"
      });
    }

    var myApplications = await expoApps.find({
      userId: uid,
      status: { $in: ["pending", "approved"] }
    }).toArray();

    for (var i = 0; i < myApplications.length; i++) {
      var otherExpo = await expos.findOne({
        _id: myApplications[i].expoId
      });

      if (!otherExpo) continue;

      if (
        new Date(expo.startDate) <= new Date(otherExpo.endDate) &&
        new Date(expo.endDate) >= new Date(otherExpo.startDate)
      ) {
        return res.status(409).json({
          Message: "You already have an application for an overlapping Expo",
          ConflictingExpo: otherExpo.title
        });
      }
    }

    var now = new Date();

    var doc = {
      userId: uid,
      expoId: expo._id,
      boothId: allocation.boothId,
      allocationId: allocation._id,
      boothNumber: allocation.boothNumber,
      companyName: company,
      message: req.body.message || "",
      status: "pending",
      documents: [],
      createdAt: now,
      updatedAt: now
    };

    var result = await expoApps.insertOne(doc);

    await expoBoothAllocations.updateOne(
      { _id: allocation._id, status: "Available" },
      {
        $set: {
          status: "Pending",
          exhibitorId: uid,
          companyName: company,
          updatedAt: now
        }
      }
    );

    return res.status(201).json({
      Message: "Expo application submitted",
      Status: "pending",
      ApplicationId: result.insertedId
    });

  } catch (error) {
    if (error && error.code === 11000) {
      return res.status(409).json({
        Message: "You already applied for this Expo"
      });
    }

    return serverError(res, error);
  }
});

/* ----------  Get my expos / applications ---------- */

router.get("/my-expos", async function (req, res) {
  try {
    var page = Math.max(1, Number(req.query.page) || 1);
    var limit = Math.min(100, Math.max(1, Number(req.query.limit) || 10));

    var match = { userId: me(req) };

    var total = await expoApps.countDocuments(match);

    var list = await expoApps.aggregate([
      { $match: match },
      { $sort: { createdAt: -1 } },
      { $skip: (page - 1) * limit },
      { $limit: limit },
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
          expoId: 1,
          boothId: 1,
          boothNumber: 1,
          companyName: 1,
          message: 1,
          status: 1,
          createdAt: 1,
          reviewedAt: 1,
          expoTitle: "$expo.title",
          documents: { $size: { $ifNull: ["$documents", []] } }
        }
      }
    ]).toArray();

    return res.json({
      Page: page,
      Limit: limit,
      Total: total,
      Applications: list
    });
  } catch (error) {
    return serverError(res, error);
  }
});

/* ----------  Withdraw an application ---------- */

router.put("/withdraw-expos/:applicationId", async function (req, res) {
  try {
    if (!ObjectId.isValid(req.params.applicationId)) {
      return res.status(400).json({ Message: "Invalid Application ID" });
    }

    var uid = me(req);

    var app = await expoApps.findOne({
      _id: new ObjectId(req.params.applicationId),
      userId: uid
    });

    if (!app) {
      return res.status(404).json({ Message: "Application not found" });
    }

    if (app.status !== "pending") {
      return res.status(409).json({
        Message: "Only pending applications can be withdrawn"
      });
    }

    var now = new Date();

    await expoApps.updateOne(
      { _id: app._id, userId: uid, status: "pending" },
      { $set: { status: "withdrawn", withdrawnAt: now, updatedAt: now } }
    );

    if (app.allocationId) {
      await expoBoothAllocations.updateOne(
        { _id: app.allocationId, exhibitorId: uid },
        {
          $set: {
            status: "Available",
            exhibitorId: null,
            companyName: null,
            updatedAt: now
          }
        }
      );
    }

    return res.json({ Message: "Application withdrawn successfully" });
  } catch (error) {
    return serverError(res, error);
  }
});

/* ---------- Get rejected applications ---------- */

router.get("/my-rejected-expos", async function (req, res) {
  try {
    var list = await expoApps.aggregate([
      { $match: { userId: me(req), status: "rejected" } },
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
          expoId: 1,
          companyName: 1,
          status: 1,
          reviewedAt: 1,
          expoTitle: "$expo.title"
        }
      }
    ]).toArray();

    return res.json({ Total: list.length, Applications: list });
  } catch (error) {
    return serverError(res, error);
  }
});

/* ---------- Get approved applications ---------- */

router.get("/my-approved-expos", async function (req, res) {
  try {
    var list = await expoApps.aggregate([
      { $match: { userId: me(req), status: "approved" } },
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
          expoId: 1,
          boothId: 1,
          boothNumber: 1,
          companyName: 1,
          status: 1,
          reviewedAt: 1,
          expoTitle: "$expo.title",
          pass: { $ifNull: ["$pass", null] }
        }
      }
    ]).toArray();

    return res.json({ Total: list.length, Applications: list });
  } catch (error) {
    return serverError(res, error);
  }
});

/* ---------- Get withdrawn applications ---------- */

router.get("/my-withdraw/expos", async function (req, res) {
  try {
    var list = await expoApps.aggregate([
      { $match: { userId: me(req), status: "withdrawn" } },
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
          expoId: 1,
          companyName: 1,
          status: 1,
          withdrawnAt: 1,
          expoTitle: "$expo.title"
        }
      }
    ]).toArray();

    return res.json({ Total: list.length, Applications: list });
  } catch (error) {
    return serverError(res, error);
  }
});

/* ----------  Get my application details ---------- */

router.get("/my-expo-details/:applicationId", async function (req, res) {
  try {
    if (!ObjectId.isValid(req.params.applicationId)) {
      return res.status(400).json({ Message: "Invalid Application ID" });
    }

    var app = await expoApps.findOne({
      _id: new ObjectId(req.params.applicationId),
      userId: me(req)
    });

    if (!app) {
      return res.status(404).json({ Message: "Application not found" });
    }

    var expo = await expos.findOne({ _id: app.expoId });

    return res.json({
      Application: {
        id: app._id,
        expoId: app.expoId,
        boothId: app.boothId,
        boothNumber: app.boothNumber,
        companyName: app.companyName,
        message: app.message,
        status: app.status,
        createdAt: app.createdAt,
        reviewedAt: app.reviewedAt || null,
        documents: (app.documents || []).map(docView)
      },
      Expo: expo
    });
  } catch (error) {
    return serverError(res, error);
  }
});

/* ---------- Document upload configuration ---------- */

var upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_FILE_BYTES,
    files: 1
  }
});

var detectType = function (buf) {
  if (buf.length >= 4 && buf.slice(0, 4).toString("latin1") === "%PDF") {
    return { ext: "pdf", mime: "application/pdf" };
  }

  if (
    buf.length >= 8 &&
    buf.slice(0, 8).equals(Buffer.from([
      0x89, 0x50, 0x4e, 0x47,
      0x0d, 0x0a, 0x1a, 0x0a
    ]))
  ) {
    return { ext: "png", mime: "image/png" };
  }

  if (
    buf.length >= 3 &&
    buf[0] === 0xff &&
    buf[1] === 0xd8 &&
    buf[2] === 0xff
  ) {
    return { ext: "jpg", mime: "image/jpeg" };
  }

  return null;
};

/* ----------  Submit application documents ---------- */


router.post(
  "/submit-documents/:applicationId",
  uploadLimiter,
  function (req, res, next) {
    upload.single("file")(req, res, function (err) {
      if (!err) return next();

      if (err.code === "LIMIT_FILE_SIZE") {
        return res.status(413).json({
          Message: "File is too large (max 5 MB)"
        });
      }

      return res.status(400).json({
        Message: 'Upload one file using field name "file"'
      });
    });
  },

  async function (req, res) {
    try {
      if (!ObjectId.isValid(req.params.applicationId)) {
        return res.status(400).json({
          Message: "Invalid Application ID"
        });
      }

      if (!req.file) {
        return res.status(400).json({
          Message: 'Send one file using field name "file"'
        });
      }

      var type = detectType(req.file.buffer);

      if (!type) {
        return res.status(400).json({
          Message: "Only PDF, PNG and JPG files are allowed"
        });
      }

      var uid = me(req);
      var appId = new ObjectId(req.params.applicationId);

      var app = await expoApps.findOne({
        _id: appId,
        userId: uid
      });

      if (!app) {
        return res.status(404).json({
          Message: "Application not found"
        });
      }

      if (app.status !== "pending") {
        return res.status(409).json({
          Message: "Documents can only be uploaded for pending applications"
        });
      }

      if ((app.documents || []).length >= MAX_DOCS_PER_APPLICATION) {
        return res.status(409).json({
          Message: "Maximum 5 documents allowed"
        });
      }

      var storedName = crypto.randomBytes(16).toString("hex");

      var uploadResult = await new Promise(function (resolve, reject) {
        var stream = cloudinary.uploader.upload_stream(
          {
            folder: "EventSphere/ExhibitorDocuments",
            public_id: storedName,
            resource_type: "raw",
            format: type.ext
          },
          function (error, result) {
            if (error) return reject(error);
            resolve(result);
          }
        );

        stream.end(req.file.buffer);
      });

      var record = {
        _id: new ObjectId(),
        originalName: String(req.file.originalname || "file")
          .replace(/[<>\x00-\x1f]/g, "")
          .slice(0, 100),

        storedName: storedName,
        cloudinaryUrl: uploadResult.secure_url,
        publicId: uploadResult.public_id,
        mime: type.mime,
        size: req.file.size,
        uploadedAt: new Date()
      };

      var result = await expoApps.updateOne(
        {
          _id: appId,
          userId: uid,
          status: "pending",
          "documents.4": { $exists: false }
        },
        {
          $push: {
            documents: record
          },
          $set: {
            updatedAt: new Date()
          }
        }
      );

      if (result.matchedCount !== 1) {
        await cloudinary.uploader.destroy(
          uploadResult.public_id,
          { resource_type: "raw" }
        );

        return res.status(409).json({
          Message: "Document limit reached or application is no longer pending"
        });
      }

      return res.status(201).json({
        Message: "Document uploaded to Cloudinary successfully",
        Document: docView(record)
      });

    } catch (error) {
      console.log("Document Upload Error:", error);
      return serverError(res, error);
    }
  }
);


/* ----------  Get submitted documents ---------- */

router.get("/get-submitted-documents/:applicationId", async function (req, res) {
  try {
    if (!ObjectId.isValid(req.params.applicationId)) {
      return res.status(400).json({ Message: "Invalid Application ID" });
    }

    var app = await expoApps.findOne(
      {
        _id: new ObjectId(req.params.applicationId),
        userId: me(req)
      },
      { projection: { documents: 1 } }
    );

    if (!app) {
      return res.status(404).json({ Message: "Application not found" });
    }

    var documents = (app.documents || []).map(docView);

    return res.json({
      Total: documents.length,
      Documents: documents
    });
  } catch (error) {
    return serverError(res, error);
  }
});

/* ---------- Get my passes ---------- */

router.get("/mypass", async function (req, res) {
  try {
    var list = await expoApps.aggregate([
      { $match: { userId: me(req), status: "approved" } },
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
          companyName: 1,
          boothNumber: 1,
          pass: { $ifNull: ["$pass", null] },
          expoTitle: "$expo.title",
          startDate: "$expo.startDate",
          endDate: "$expo.endDate",
          location: "$expo.location"
        }
      }
    ]).toArray();

    return res.json({
      Total: list.length,
      Passes: list
    });
  } catch (error) {
    return serverError(res, error);
  }
});

/* ---------- Download pass ---------- */

router.get("/download-pass/:applicationId", async function (req, res) {
  try {
    var applicationId = req.params.applicationId;
    var format = (req.query.format || "pdf").toLowerCase();

    if (!ObjectId.isValid(applicationId)) {
      return res.status(400).json({
        Message: "Invalid Application ID"
      });
    }

    var allowedFormats = ["pdf", "jpg", "png", "qr", "docx"];

    if (!allowedFormats.includes(format)) {
      return res.status(400).json({
        Message: "Invalid format. Use pdf, jpg, png, qr or docx"
      });
    }

    var pass = await expoApps.aggregate([
      {
        $match: {
          _id: new ObjectId(applicationId),
          userId: me(req),
          status: "approved"
        }
      },
      {
        $lookup: {
          from: "expos",
          localField: "expoId",
          foreignField: "_id",
          as: "expo"
        }
      },
      { $unwind: "$expo" }
    ]).next();

    if (!pass) {
      return res.status(404).json({
        Message: "Approved pass not found"
      });
    }

    var QRCode = require("qrcode");
    var PDFDocument = require("pdfkit");
    var sharp = require("sharp");
    var {
      Document,
      Paragraph,
      TextRun,
      Packer
    } = require("docx");

    var passData = {
      ApplicationId: pass._id.toString(),
      CompanyName: pass.companyName,
      ExpoTitle: pass.expo.title,
      BoothNumber: pass.boothNumber,
      StartDate: pass.expo.startDate,
      EndDate: pass.expo.endDate,
      Location: pass.expo.location
    };

    var qrData = JSON.stringify(passData);

    var qrBuffer = await QRCode.toBuffer(qrData, {
      width: 400,
      margin: 2
    });

    var fileName = "Exhibitor-Pass-" + pass._id;

    // QR CODE DOWNLOAD
    if (format === "qr") {
      res.setHeader("Content-Type", "image/png");
      res.setHeader(
        "Content-Disposition",
        'attachment; filename="' + fileName + '-QR.png"'
      );

      return res.send(qrBuffer);
    }

    // PNG DOWNLOAD
    if (format === "png") {
      var pngBuffer = await sharp({
        create: {
          width: 900,
          height: 600,
          channels: 3,
          background: "#ffffff"
        }
      })
        .composite([
          {
            input: Buffer.from(
              "<svg width='900' height='600'>" +
              "<text x='40' y='65' font-size='34' font-weight='bold'>EXHIBITOR PASS</text>" +
              "<text x='40' y='140' font-size='25'>Company: " + String(pass.companyName || "") + "</text>" +
              "<text x='40' y='200' font-size='25'>Expo: " + String(pass.expo.title || "") + "</text>" +
              "<text x='40' y='260' font-size='25'>Booth: " + String(pass.boothNumber || "") + "</text>" +
              "<text x='40' y='320' font-size='22'>Location: " + String(pass.expo.location || "") + "</text>" +
              "</svg>"
            ),
            top: 0,
            left: 0
          },
          {
            input: qrBuffer,
            top: 350,
            left: 40
          }
        ])
        .png()
        .toBuffer();

      res.setHeader("Content-Type", "image/png");
      res.setHeader(
        "Content-Disposition",
        'attachment; filename="' + fileName + '.png"'
      );

      return res.send(pngBuffer);
    }

    // JPEG DOWNLOAD
    if (format === "jpg") {
      var jpgBuffer = await sharp({
        create: {
          width: 900,
          height: 600,
          channels: 3,
          background: "#ffffff"
        }
      })
        .composite([
          {
            input: qrBuffer,
            top: 150,
            left: 250
          }
        ])
        .jpeg()
        .toBuffer();

      res.setHeader("Content-Type", "image/jpeg");
      res.setHeader(
        "Content-Disposition",
        'attachment; filename="' + fileName + '.jpg"'
      );

      return res.send(jpgBuffer);
    }

    // PDF DOWNLOAD
    if (format === "pdf") {
      var doc = new PDFDocument({
        size: "A4",
        margin: 50
      });

      var chunks = [];

      doc.on("data", function (chunk) {
        chunks.push(chunk);
      });

      doc.on("end", function () {
        var pdfBuffer = Buffer.concat(chunks);

        res.setHeader("Content-Type", "application/pdf");
        res.setHeader(
          "Content-Disposition",
          'attachment; filename="' + fileName + '.pdf"'
        );

        res.send(pdfBuffer);
      });

      doc.fontSize(25).text("EXHIBITOR PASS", {
        align: "center"
      });

      doc.moveDown(2);

      doc.fontSize(14);
      doc.text("Company: " + (pass.companyName || ""));
      doc.moveDown();
      doc.text("Expo: " + (pass.expo.title || ""));
      doc.moveDown();
      doc.text("Booth Number: " + (pass.boothNumber || ""));
      doc.moveDown();
      doc.text("Start Date: " + (pass.expo.startDate || ""));
      doc.moveDown();
      doc.text("End Date: " + (pass.expo.endDate || ""));
      doc.moveDown();
      doc.text("Location: " + (pass.expo.location || ""));

      doc.moveDown(2);
      doc.image(qrBuffer, {
        width: 180,
        align: "center"
      });

      doc.end();

      return;
    }

    // DOCX DOWNLOAD
    if (format === "docx") {
      var document = new Document({
        sections: [
          {
            children: [
              new Paragraph({
                children: [
                  new TextRun({
                    text: "EXHIBITOR PASS",
                    bold: true,
                    size: 32
                  })
                ]
              }),
              new Paragraph("Company: " + (pass.companyName || "")),
              new Paragraph("Expo: " + (pass.expo.title || "")),
              new Paragraph("Booth Number: " + (pass.boothNumber || "")),
              new Paragraph("Start Date: " + (pass.expo.startDate || "")),
              new Paragraph("End Date: " + (pass.expo.endDate || "")),
              new Paragraph("Location: " + (pass.expo.location || "")),
              new Paragraph("Application ID: " + pass._id.toString())
            ]
          }
        ]
      });

      var docxBuffer = await Packer.toBuffer(document);

      res.setHeader(
        "Content-Type",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
      );

      res.setHeader(
        "Content-Disposition",
        'attachment; filename="' + fileName + '.docx"'
      );

      return res.send(docxBuffer);
    }

  } catch (error) {
    return serverError(res, error);
  }
});





/* ================= BOOTH APIs ================= */

/* ---------- Available booths ---------- */
// GET /exhibitor/expos/:expoId/booths/available

router.get(
  "/expos/:expoId/booths/available",
  async function (req, res) {
    try {
      var expo = await expos.findOne({
        _id: new ObjectId(req.params.expoId),
        status: "published"
      });

      if (!expo) {
        return res.status(404).json({
          Message: "Expo not found"
        });
      }

      var list = await booths.find({
        expoId: expo._id,
        exhibitorId: null
      })
        .project({
          boothNumber: 1,
          size: 1,
          price: 1,
          notes: 1,
          x: 1,
          y: 1,
          width: 1,
          height: 1
        })
        .sort({ boothNumber: 1 })
        .limit(MAX_BOOTHS_PER_EXPO)
        .toArray();

      return res.json({
        Expo: {
          id: expo._id,
          title: expo.title,
          startDate: expo.startDate,
          endDate: expo.endDate
        },
        FloorPlan: expo.floorPlan,
        Booths: list
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

/* ---------- My booths ---------- */
// GET /exhibitor/booths/mine

router.get("/booths/mine", async function (req, res) {
  try {
    var list = await booths.aggregate([
      {
        $match: {
          exhibitorId: me(req)
        }
      },
      {
        $sort: {
          assignedAt: -1
        }
      },
      {
        $limit: 100
      },
      {
        $lookup: {
          from: "expos",
          localField: "expoId",
          foreignField: "_id",
          as: "expo"
        }
      },
      {
        $unwind: {
          path: "$expo",
          preserveNullAndEmptyArrays: true
        }
      },
      {
        $project: {
          boothNumber: 1,
          size: 1,
          price: 1,
          notes: 1,
          x: 1,
          y: 1,
          width: 1,
          height: 1,
          display: 1,
          assignedAt: 1,
          expoId: 1,
          expoTitle: "$expo.title"
        }
      }
    ]).toArray();

    return res.json({
      Booths: list
    });

  } catch (error) {
    return serverError(res, error);
  }
});

/* ---------- Select a booth ---------- */
// POST /exhibitor/booths/:boothId/select

router.post(
  "/booths/:boothId/select",
  async function (req, res) {
    try {
      var uid = me(req);
      var boothId = new ObjectId(req.params.boothId);

      var booth = await booths.findOne({
        _id: boothId
      });

      if (!booth) {
        return res.status(404).json({
          Message: "Booth not found"
        });
      }

      var expo = await expos.findOne({
        _id: booth.expoId,
        status: "published"
      });

      if (!expo || expo.endDate <= new Date()) {
        return res.status(409).json({
          Message: "This expo is not open for booth selection"
        });
      }

      var application = await expoApps.findOne(
        {
          userId: uid,
          expoId: booth.expoId,
          status: "approved"
        },
        {
          projection: {
            _id: 1
          }
        }
      );

      if (!application) {
        return res.status(403).json({
          Message: "You need an approved application for this expo first"
        });
      }

      var held = await booths.countDocuments({
        expoId: booth.expoId,
        exhibitorId: uid
      });

      if (held >= MAX_BOOTHS_PER_EXHIBITOR) {
        return res.status(409).json({
          Message:
            "You already hold a booth in this expo (limit " +
            MAX_BOOTHS_PER_EXHIBITOR +
            ")"
        });
      }

      var company = await companyNameOf(uid);
      var now = new Date();

      var b = unwrap(await booths.findOneAndUpdate(
        {
          _id: boothId,
          exhibitorId: null
        },
        {
          $set: {
            exhibitorId: uid,
            companyName: company,
            assignedAt: now,
            updatedAt: now
          }
        },
        {
          returnDocument: "after"
        }
      ));

      if (!b) {
        return res.status(409).json({
          Message: "This booth was just taken. Please choose another one."
        });
      }

      var after = await booths.countDocuments({
        expoId: booth.expoId,
        exhibitorId: uid
      });

      if (after > MAX_BOOTHS_PER_EXHIBITOR) {
        await booths.updateOne(
          {
            _id: boothId,
            exhibitorId: uid
          },
          {
            $set: {
              exhibitorId: null,
              companyName: null,
              updatedAt: new Date()
            },
            $unset: {
              assignedAt: ""
            }
          }
        );

        return res.status(409).json({
          Message: "Booth limit reached for this expo"
        });
      }

      return res.json({
        Message: "Booth reserved",
        Booth: b
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

/* ---------- Update booth display details ---------- */
// PUT /exhibitor/booths/:boothId

router.put(
  "/booths/:boothId",
  validate(boothInfoSchema),
  async function (req, res) {
    try {
      var d = defined(req.body);
      var set = {
        updatedAt: new Date()
      };

      Object.keys(d).forEach(function (k) {
        set["display." + k] = d[k];
      });

      var boothId = new ObjectId(req.params.boothId);

      var b = unwrap(await booths.findOneAndUpdate(
        {
          _id: boothId,
          exhibitorId: me(req)
        },
        {
          $set: set
        },
        {
          returnDocument: "after"
        }
      ));

      if (!b) {
        return res.status(404).json({
          Message: "Booth not found or it is not yours"
        });
      }

      return res.json({
        Message: "Booth information updated",
        Booth: b
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

/* ================= PRODUCTS & SERVICES ================= */

/* ---------- Add product/service ---------- */
// POST /exhibitor/products

router.post(
  "/products",
  validate(createProductSchema),
  async function (req, res) {
    try {
      var uid = me(req);

      var count = await products.countDocuments({
        userId: uid
      });

      if (count >= MAX_PRODUCTS) {
        return res.status(409).json({
          Message: "Limit reached (" + MAX_PRODUCTS + " products/services)"
        });
      }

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
        updatedAt: now
      };

      var r = await products.insertOne(doc);
      doc._id = r.insertedId;

      return res.status(201).json({
        Message: "Added",
        Product: doc
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

/* ---------- List products/services ---------- */
// GET /exhibitor/products

router.get("/products", async function (req, res) {
  try {
    var list = await products.find({
      userId: me(req)
    })
      .sort({ createdAt: -1 })
      .limit(MAX_PRODUCTS)
      .toArray();

    return res.json({
      Products: list
    });

  } catch (error) {
    return serverError(res, error);
  }
});

/* ---------- Update product/service ---------- */
// PUT /exhibitor/products/:productId

router.put(
  "/products/:productId",
  validate(updateProductSchema),
  async function (req, res) {
    try {
      var set = Object.assign(
        {},
        defined(req.body),
        {
          updatedAt: new Date()
        }
      );

      var doc = unwrap(await products.findOneAndUpdate(
        {
          _id: new ObjectId(req.params.productId),
          userId: me(req)
        },
        {
          $set: set
        },
        {
          returnDocument: "after"
        }
      ));

      if (!doc) {
        return res.status(404).json({
          Message: "Not found"
        });
      }

      return res.json({
        Message: "Updated",
        Product: doc
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

/* ---------- Delete product/service ---------- */
// DELETE /exhibitor/products/:productId

router.delete(
  "/products/:productId",
  async function (req, res) {
    try {
      var del = await products.deleteOne({
        _id: new ObjectId(req.params.productId),
        userId: me(req)
      });

      if (del.deletedCount !== 1) {
        return res.status(404).json({
          Message: "Not found"
        });
      }

      return res.json({
        Message: "Deleted"
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

/* ================= BOOTH STAFF APIs ================= */

// Check whether booth belongs to this exhibitor
async function isMyBooth(uid, boothId) {
  var b = await booths.findOne(
    {
      _id: new ObjectId(boothId),
      exhibitorId: uid
    },
    {
      projection: {
        _id: 1
      }
    }
  );

  return !!b;
}

/* ---------- Add staff member ---------- */
// POST /exhibitor/staff

router.post(
  "/staff",
  validate(createStaffSchema),
  async function (req, res) {
    try {
      var uid = me(req);
      var input = req.body;

      var count = await staff.countDocuments({
        userId: uid
      });

      if (count >= MAX_STAFF) {
        return res.status(409).json({
          Message: "Limit reached (" + MAX_STAFF + " staff members)"
        });
      }

      if (
        input.boothId &&
        !(await isMyBooth(uid, input.boothId))
      ) {
        return res.status(400).json({
          Message: "boothId must be one of your booths"
        });
      }

      var now = new Date();

      var doc = {
        userId: uid,
        name: input.name,
        position: input.position || "",
        email: input.email || null,
        phone: input.phone || null,
        boothId: input.boothId
          ? new ObjectId(input.boothId)
          : null,
        createdAt: now,
        updatedAt: now
      };

      var r = await staff.insertOne(doc);
      doc._id = r.insertedId;

      return res.status(201).json({
        Message: "Staff member added",
        Staff: doc
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

/* ---------- List staff ---------- */
// GET /exhibitor/staff

router.get("/staff", async function (req, res) {
  try {
    var list = await staff.find({
      userId: me(req)
    })
      .sort({ createdAt: -1 })
      .limit(MAX_STAFF)
      .toArray();

    return res.json({
      Staff: list
    });

  } catch (error) {
    return serverError(res, error);
  }
});

/* ---------- Update staff member ---------- */
// PUT /exhibitor/staff/:staffId

router.put(
  "/staff/:staffId",
  validate(updateStaffSchema),
  async function (req, res) {
    try {
      var uid = me(req);
      var d = defined(req.body);

      if (
        d.boothId &&
        !(await isMyBooth(uid, d.boothId))
      ) {
        return res.status(400).json({
          Message: "boothId must be one of your booths"
        });
      }

      if (d.boothId) {
        d.boothId = new ObjectId(d.boothId);
      }

      var doc = unwrap(await staff.findOneAndUpdate(
        {
          _id: new ObjectId(req.params.staffId),
          userId: uid
        },
        {
          $set: Object.assign(
            {},
            d,
            {
              updatedAt: new Date()
            }
          )
        },
        {
          returnDocument: "after"
        }
      ));

      if (!doc) {
        return res.status(404).json({
          Message: "Staff member not found"
        });
      }

      return res.json({
        Message: "Updated",
        Staff: doc
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

/* ---------- Delete staff member ---------- */
// DELETE /exhibitor/staff/:staffId

router.delete(
  "/staff/:staffId",
  async function (req, res) {
    try {
      var del = await staff.deleteOne({
        _id: new ObjectId(req.params.staffId),
        userId: me(req)
      });

      if (del.deletedCount !== 1) {
        return res.status(404).json({
          Message: "Staff member not found"
        });
      }

      return res.json({
        Message: "Removed"
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

/* ================= MESSAGE & NEIGHBOR APIs ================= */

/* ---------- My messages ---------- */
// GET /exhibitor/messages

router.get("/messages", async function (req, res) {
  try {
    var q = parseQuery(messageQuerySchema, req, res);

    if (!q) return;

    var uid = me(req);
    var sent = q.box === "sent";

    var filter = sent
      ? { fromUserId: uid }
      : { toUserId: uid };

    var otherField = sent
      ? "toUserId"
      : "fromUserId";

    var r = await Promise.all([
      messages.countDocuments(filter),

      messages.countDocuments({
        toUserId: uid,
        readAt: null
      }),

      messages.aggregate([
        {
          $match: filter
        },
        {
          $sort: {
            createdAt: -1
          }
        },
        {
          $skip: (q.page - 1) * q.limit
        },
        {
          $limit: q.limit
        },
        {
          $lookup: {
            from: "users",
            localField: otherField,
            foreignField: "_id",
            as: "other"
          }
        },
        {
          $unwind: {
            path: "$other",
            preserveNullAndEmptyArrays: true
          }
        },
        {
          $project: {
            subject: 1,
            body: 1,
            createdAt: 1,
            readAt: 1,
            fromUserId: 1,
            toUserId: 1,

            otherName: {
              $ifNull: [
                "$other.name",
                "Organizer"
              ]
            },

            otherRole: "$other.role"
          }
        }
      ]).toArray()
    ]);

    return res.json({
      Page: q.page,
      Limit: q.limit,
      Box: q.box,
      Total: r[0],
      Unread: r[1],
      Messages: r[2]
    });

  } catch (error) {
    return serverError(res, error);
  }
});

/* ---------- Mark message as read ---------- */
// PATCH /exhibitor/messages/:messageId/read

router.patch(
  "/messages/:messageId/read",
  async function (req, res) {
    try {
      var m = await messages.findOne(
        {
          _id: new ObjectId(req.params.messageId),
          toUserId: me(req)
        },
        {
          projection: {
            readAt: 1
          }
        }
      );

      if (!m) {
        return res.status(404).json({
          Message: "Message not found"
        });
      }

      if (!m.readAt) {
        await messages.updateOne(
          {
            _id: m._id,
            readAt: null
          },
          {
            $set: {
              readAt: new Date()
            }
          }
        );
      }

      return res.json({
        Message: "Marked as read"
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

/* ---------- Check messaging permission ---------- */

async function canMessage(uid, toId) {
  var target = await users.findOne(
    {
      _id: toId,
      status: "active"
    },
    {
      projection: {
        role: 1
      }
    }
  );

  if (!target) return false;

  if (target.role === "Admin") {
    return true;
  }

  if (target.role !== "Exhibitor") {
    return false;
  }

  var myExpos = await booths.distinct(
    "expoId",
    {
      exhibitorId: uid
    }
  );

  if (!myExpos.length) {
    return false;
  }

  var shared = await booths.findOne({
    exhibitorId: toId,
    expoId: {
      $in: myExpos
    }
  }, {
    projection: {
      _id: 1
    }
  });

  return !!shared;
}

/* ---------- Send message ---------- */
// POST /exhibitor/messages

router.post(
  "/messages",
  messageLimiter,
  validate(messageSchema),
  async function (req, res) {
    try {
      var uid = me(req);

      var to = req.body.toUserId
        ? new ObjectId(req.body.toUserId)
        : null;

      if (to && to.equals(uid)) {
        return res.status(400).json({
          Message: "You cannot message yourself"
        });
      }

      if (
        to &&
        !(await canMessage(uid, to))
      ) {
        return res.status(403).json({
          Message:
            "You can only message organizers or exhibitors who share an expo with you"
        });
      }

      var doc = {
        fromUserId: uid,
        fromRole: "Exhibitor",
        toUserId: to,
        subject: req.body.subject,
        body: req.body.body,
        createdAt: new Date(),
        readAt: null
      };

      var r = await messages.insertOne(doc);

      return res.status(201).json({
        Message: "Message sent",
        MessageId: r.insertedId
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

/* ---------- Neighboring exhibitors ---------- */
// GET /exhibitor/neighbors

router.get(
  "/neighbors",
  async function (req, res) {
    try {
      var q = parseQuery(
        neighborQuerySchema,
        req,
        res
      );

      if (!q) return;

      var uid = me(req);

      var mine = await booths.distinct(
        "expoId",
        {
          exhibitorId: uid
        }
      );

      if (q.expoId) {
        mine = mine.filter(function (id) {
          return String(id) === q.expoId;
        });
      }

      if (mine.length === 0) {
        return res.json({
          Neighbors: []
        });
      }

      var list = await booths.aggregate([
        {
          $match: {
            expoId: {
              $in: mine
            },
            exhibitorId: {
              $nin: [null, uid]
            }
          }
        },
        {
          $limit: 200
        },
        {
          $lookup: {
            from: "exhibitor_profiles",
            localField: "exhibitorId",
            foreignField: "userId",
            as: "profile"
          }
        },
        {
          $unwind: {
            path: "$profile",
            preserveNullAndEmptyArrays: true
          }
        },
        {
          $project: {
            expoId: 1,
            boothNumber: 1,
            exhibitorId: 1,
            companyName: 1,
            category: "$profile.category",
            website: "$profile.website",
            contactEmail: "$profile.contactEmail",
            contactPhone: "$profile.contactPhone"
          }
        }
      ]).toArray();

      return res.json({
        Neighbors: list
      });

    } catch (error) {
      return serverError(res, error);
    }
  }
);

/* ================= EXPORT ROUTER ================= */

module.exports = router;