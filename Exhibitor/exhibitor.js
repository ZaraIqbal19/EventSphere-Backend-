var express = require('express')
var bcrypt = require("bcryptjs")
var jwt = require('jsonwebtoken')
var router = express.Router();
require("dotenv").config();
var { MongoClient} = require("mongodb");
var mongoserver = new MongoClient(process.env.MONGO_URL);
var db = mongoserver.db("EventSphereManagement");
mongoserver.connect()
var exhibitor = db.collection("Exhibitor")

