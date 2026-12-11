var express = require('express')
// var bcrypt = require("bcryptjs")
// var jwt = require('jsonwebtoken')
const rateLimit = require("express-rate-limit");
var router = express.Router();
require("dotenv").config();
var {MongoClient} = require("mongodb");
var mongoserver = new MongoClient(process.env.MONGO_URL);
var db = mongoserver.db("EventSphereManagement");
mongoserver.connect()
var organizer = db.collection("Organizer")
var Expo = db.collection("Expo")


//random api to get all organizers
router.get('/', async (req, res) => {
    try {
        const organizers = await organizer.find().toArray();
        res.json(organizers);
    } catch (error) {
        console.error('Error fetching organizers:', error);
        res.status(500).json({ message: 'Internal Server Error' });
    }
});

            // SETTING CRUD FOR EXPO
// ===== Settings (yahan se limits badal sakte ho) =====
const MAX_EXPOS = 100;           // database me total max Expo
const MAX_EXPOS_PER_DATE = 3;    // ek date par max Expo
const ALLOWED_FIELDS = ["title", "date", "location", "description", "theme"];

// ===== Rate limiter: 15 minute me max 10 requests =====
const createExpoLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    message: "Too many requests. Please try again after 15 minutes."
  }
});
                //  POST API
router.post("/expo", createExpoLimiter, async (req, res) => {
  try {
    // ===== 0) Body check + sirf 5 allowed fields =====
    if (!req.body || typeof req.body !== "object" || Array.isArray(req.body)) {
      return res.status(400).json({
        success: false,
        message: "Request body must be a valid JSON object."
      });
    }

    const extraFields = Object.keys(req.body).filter(
      (key) => !ALLOWED_FIELDS.includes(key)
    );

    if (extraFields.length > 0) {
      return res.status(400).json({
        success: false,
        message: `Extra fields not allowed: ${extraFields.join(", ")}`,
        allowedFields: ALLOWED_FIELDS
      });
    }

    const { title, date, location, description, theme } = req.body;

    // ===== 1) Sab fields string aur non-empty =====
    const errors = {};
    const fields = { title, date, location, description, theme };

    for (const [key, value] of Object.entries(fields)) {
      if (typeof value !== "string" || !value.trim()) {
        errors[key] = `${key} is required.`;
      }
    }

    if (Object.keys(errors).length > 0) {
      return res.status(400).json({
        success: false,
        message: "Validation failed.",
        errors
      });
    }

    // ===== 2) Trim + extra spaces hatao =====
    const clean = {
      title: title.trim().replace(/\s+/g, " "),
      date: date.trim(),
      location: location.trim().replace(/\s+/g, " "),
      description: description.trim(),
      theme: theme.trim().replace(/\s+/g, " ")
    };

    // ===== 3) Length check =====
    if (clean.title.length < 3 || clean.title.length > 100) {
      errors.title = "title must be 3-100 characters.";
    }
    if (clean.location.length < 3 || clean.location.length > 150) {
      errors.location = "location must be 3-150 characters.";
    }
    if (clean.description.length < 10 || clean.description.length > 2000) {
      errors.description = "description must be 10-2000 characters.";
    }
    if (clean.theme.length < 2 || clean.theme.length > 100) {
      errors.theme = "theme must be 2-100 characters.";
    }

    // ===== 4) Date check (galat, aaj ki aur past date reject) =====
    const parsedDate = new Date(`${clean.date}T00:00:00.000Z`);
    const isValidDate =
      /^\d{4}-\d{2}-\d{2}$/.test(clean.date) &&
      !isNaN(parsedDate) &&
      parsedDate.toISOString().slice(0, 10) === clean.date;

    if (!isValidDate) {
      errors.date = "Invalid date. Use YYYY-MM-DD format.";
    } else {
      const today = new Date();
      today.setUTCHours(0, 0, 0, 0);

      if (parsedDate <= today) {
        errors.date = "Date must be a future date.";
      }
    }

    if (Object.keys(errors).length > 0) {
      return res.status(400).json({
        success: false,
        message: "Validation failed.",
        errors
      });
    }

    // ===== 5) Total entries limit =====
    const totalExpos = await Expo.countDocuments();

    if (totalExpos >= MAX_EXPOS) {
      return res.status(403).json({
        success: false,
        message: `Expo limit reached. Maximum ${MAX_EXPOS} expos allowed.`,
        currentCount: totalExpos,
        maxAllowed: MAX_EXPOS
      });
    }

    // ===== 6) Ek date par limit =====
    const sameDateCount = await Expo.countDocuments({ date: parsedDate });

    if (sameDateCount >= MAX_EXPOS_PER_DATE) {
      return res.status(403).json({
        success: false,
        message: `Maximum ${MAX_EXPOS_PER_DATE} expos allowed on the same date.`
      });
    }

    // ===== 7) Duplicate check (case-insensitive title) =====
    const existingExpo = await Expo.findOne(
      { title: clean.title, date: parsedDate },
      { collation: { locale: "en", strength: 2 } }
    );

    if (existingExpo) {
      return res.status(409).json({
        success: false,
        message: "This Expo already exists on this date!"
      });
    }

    // ===== 8) Save =====
    const newExpo = {
      ...clean,
      date: parsedDate,
      createdAt: new Date(),
      updatedAt: new Date()
    };

    const savedExpo = await Expo.insertOne(newExpo);

    return res.status(201).json({
      success: true,
      message: "Expo created successfully!",
      data: { _id: savedExpo.insertedId, ...newExpo }
    });

  } catch (error) {
    console.error("Expo Creation Error:", error);

    return res.status(500).json({
      success: false,
      message: "Failed to create Expo.",
      // error detail sirf development me dikhao
      ...(process.env.NODE_ENV !== "production" && { error: error.message })
    });
  }
});

                   // GET: Get All Expos
router.get("/expos", async (req, res) => {
  try {
    const expos = await Expo.find().toArray();

    return res.json({
      success: true,
      message: "All Expos fetched successfully!",
      totalExpos: expos.length,
      data: expos
    });

  } catch (error) {
    return res.json({
      success: false,
      message: "Failed to fetch Expos.",
      error: error.message
    });
  }
});



// GET: Get Expo Details by ID
router.get("/expo/:id", async (req, res) => {
  try {
    const { ObjectId } = require("mongodb");
    const expoId = req.params.id;

    // Check valid MongoDB ID
    if (!ObjectId.isValid(expoId)) {
      return res.json({
        success: false,
        message: "Invalid Expo ID."
      });
    }

                   // Find Expo by ID
    const expo = await Expo.findOne({
      _id: new ObjectId(expoId)
    });

    if (!expo) {
      return res.json({
        success: false,
        message: "Expo not found."
      });
    }

    return res.json({
      success: true,
      message: "Expo details fetched successfully!",
      data: expo
    });

  } catch (error) {
    return res.json({
      success: false,
      message: "Failed to fetch Expo details.",
      error: error.message
    });
  }
});

        //  UPDATE EXPO
const { ObjectId } = require("mongodb");

router.put("/expo/:id", async (req, res) => {
  try {
    const id = req.params.id;

    if (!ObjectId.isValid(id)) {
      return res.json({
        success: false,
        message: "Invalid Expo ID"
      });
    }

    const result = await Expo.updateOne(
      { _id: new ObjectId(id) },
      {
        $set: {
          title: req.body.title,
          date: req.body.date,
          location: req.body.location,
          description: req.body.description,
          theme: req.body.theme
        }
      }
    );

    if (result.matchedCount === 0) {
      return res.json({
        success: false,
        message: "Expo ID not found"
      });
    }

    return res.json({
      success: true,
      message: "Expo updated successfully",
      matched: result.matchedCount,
      modified: result.modifiedCount
    });

  } catch (error) {
    return res.json({
      success: false,
      message: error.message
    });
  }
});

                     // DELETE Expo by ID
router.delete("/expo/:id", async (req, res) => {
  try {
    const { ObjectId } = require("mongodb");
    const expoId = req.params.id;

    if (!ObjectId.isValid(expoId)) {
      return res.json({
        success: false,
        message: "Invalid Expo ID"
      });
    }

    const result = await Expo.deleteOne({
      _id: new ObjectId(expoId)
    });

    if (result.deletedCount === 0) {
      return res.json({
        success: false,
        message: "Expo not found"
      });
    }

    res.json({
      success: true,
      message: "Expo deleted successfully!"
    });

  } catch (error) {
    res.json({
      success: false,
      message: error.message
    });
  }
});


module.exports = router
