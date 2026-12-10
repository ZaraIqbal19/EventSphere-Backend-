var express = require('express')
var bcrypt = require("bcryptjs")
var jwt = require('jsonwebtoken')
var router = express.Router();
require("dotenv").config();
var {MongoClient} = require("mongodb");
var mongoserver = new MongoClient(process.env.MONGO_URL);
var db = mongoserver.db("EventSphereManagement");
mongoserver.connect()
var attendee = db.collection("Attendee")

// //register api

// router.post("/register", async (req, res) => {
//   try {
//     await mongoserver.connect();
//     var input = req.body;
//     var hashedpassword = await bcrypt.hash(input.password, 10);
//     var obj = {
//       name: input.name,
//       email: input.email,
//       phone: input.phone,
//       password: hashedpassword,
//       city: input.city || "",
//       role: "Attendee",
//       status: "Active",
//       createdAt: new Date()
//     };
//     var query = await attendee.insertOne(obj);
//     if (query) {
//       sendemail(
//         input.email,
//         "Account Created",
//         "Dear " + input.name + " ! Your account has been created"
//       );
//       res.json({ Message: "Registration Successful" });
//     } 
//     else {
//       res.json({ Message: "Error" });
//     }
//   } 
//   catch (error){
//     res.json({ Message: error.message });
//   }
// });



// //login api
// router.post("/login", async (req, res) => {
//   await mongoserver.connect();
//   var input = req.body;
//   var user = await attendee.findOne({ email: input.email });
//   if (user) {
//     var hash = user.password;
//     var passmatched = await bcrypt.compare(input.password, hash);
//     if (passmatched) {
//       sendemail("hassan@aptechgdn.net","Acccount Logged In","Dear " + user.name + " ! Your account was logged in recently")
//       var token = jwt.sign({"email":user.email},process.env.SECRET_KEY,{expiresIn:'1h'})
//       if (user.role == "Organizer" || user.role == "organizer") {
//         res.json({ Message: "Login Successfull Admin !","Role":user.role ,"Token":token});
//       } else {
//          res.json({"Message":"Login Successfull User!","Role":user.role ,"Token":token})
//       }
//     } else {
//       res.json({ Message: "Wrong Credentials !" });
//     }
//   } else {
//     res.json({ Message: "No User Found" });
//   }
// });

// //delete api
// router.delete("/delete", async (req, res) => {
//   var inp = req.body;
//   var query = await attendee
//     .deleteOne({ _id: new ObjectId(inp) });
//   if (query) {
//     res.json({ Message: "Deleted" });
//   } else {
//     res.json({ Message: "Error" });
//   }
// });

module.exports = router