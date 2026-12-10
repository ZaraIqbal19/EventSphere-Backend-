var express = require('express')
// var bcrypt = require("bcryptjs")
// var jwt = require('jsonwebtoken')
var router = express.Router();
// require("dotenv").config();
// var {MongoClient} = require("mongodb");
// var mongoserver = new MongoClient(process.env.MONGO_URL);
// var db = mongoserver.db("EventSphereManagement");
// mongoserver.connect()
// var exhibitor = db.collection("Exhibitor")

//random api to get all exhibitors
// router.get('/', async (req, res) => {
//     try {
//         const exhibitors = await exhibitor.find().toArray();
//         res.json(exhibitors);
//     } catch (error) {
//         console.error('Error fetching exhibitors:', error);
//         res.status(500).json({ message: 'Internal Server Error' });
//     }
// });

module.exports = router