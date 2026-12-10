require('dotenv').config();
var express = require('express')
var server = express()
var jwt = require('jsonwebtoken')
var multer = require('multer')
var cors = require('cors')
var organizerapis = require('./Organizer/organizer')
var exhibitorapis = require('./Exhibitor/exhibitor')
var attendeeapis = require('./Attendee/attendee')
server.use(express.json())
server.use(cors())
server.use('/organizer', organizerapis)
server.use('/exhibitor', exhibitorapis)
server.use('/attendee', attendeeapis)

server.listen(process.env.PORT, () => {
    console.log(`Server is running on port ${process.env.PORT}`)
})