var express = require('express')
var bcrypt = require("bcryptjs")
var jwt = require('jsonwebtoken')
var router = express.Router();
require("dotenv").config();
var {MongoClient} = require("mongodb");
var mongoserver = new MongoClient(process.env.MONGO_URL);
var db = mongoserver.db("EventSphereManagement");
mongoserver.connect()
var organizer = db.collection("Organizer")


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

module.exports = router
