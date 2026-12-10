var express = require('express')
// var bcrypt = require("bcryptjs")
// var jwt = require('jsonwebtoken')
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


// POST: Create a new Expo
router.post("/expo", async (req, res) => {
  try {
    const { title, date, location, description, theme } = req.body;

    if (!title || !date || !location || !description || !theme) {
      return res.json({
        success: false,
        message: "All fields are required."
      });
    }

    const newExpo = {
      title,
      date,
      location,
      description,
      theme
    };

    // Check duplicate Expo
const existingExpo = await Expo.findOne({
  title: title,
  date: date
});

if (existingExpo) {
  return res.json({
    success: false,
    message: "This Expo already exists on this date!"
  });
}

    const savedExpo = await Expo.insertOne(newExpo);

    return res.json({
      success: true,
      message: "Expo created successfully!",
      data: {
        _id: savedExpo.insertedId,
        title,
        date,
        location,
        description,
        theme
      }
    });

  } catch (error) {
    return res.json({
      success: false,
      message: "Failed to create Expo.",
      error: error.message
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
