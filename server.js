require('dotenv').config();
var express = require('express');
var server = express();
// Import Middleware Packages
var helmet = require('helmet');
var cookieParser = require('cookie-parser');
var cors = require('cors');
var crypto = require('crypto');
var { sendSessionReminders } = require('./Services/notify');
// Lets the chatbot call this server's own APIs without sharing one IP rate limit
global.internalKey = crypto.randomBytes(32).toString('hex');
// Import API Routes
var authapis = require('./Authentication & Authorization/auth');
var organizerapis = require('./Organizer/organizer');
var exhibitorapis = require('./Exhibitor/exhibitor');
var attendeeapis = require('./Attendee/attendee');
var communicationapis = require('./Communication/communication');
var notificationapis = require('./Notifications/notifications');
var chatbotapis = require('./Chatbot/chatbot');

// General Middleware
server.use(express.json({ limit: "100kb" }));
server.use(function (req, res, next) {
    if (req.body === undefined) req.body = {};
    next();
});
server.use(function (req, res, next) {
    var started = Date.now();
    res.on("finish", function () {
        console.log(`${new Date().toISOString()} ${req.method} ${req.originalUrl.split("?")[0]} ${res.statusCode} ${Date.now() - started}ms`);
    });
    next();
});

// CORS Configuration

server.use(cors({
    origin: process.env.CLIENT_URL || "https://event-sphere-front-end.vercel.app" || "http://localhost:3000",
    credentials: true
}));


server.disable('x-powered-by');

server.use(helmet());
server.use(cookieParser());

// Authentication & Authorization Routes
server.use('/auth', authapis);

// Organizer Routes
server.use('/organizer', organizerapis);

// Exhibitor Routes
server.use('/exhibitor', exhibitorapis);

// Attendee Routes
server.use('/attendee', attendeeapis);

// Shared Routes (all roles)
server.use('/communication', communicationapis);
server.use('/notifications', notificationapis);
server.use('/chatbot', chatbotapis);

// Home Route - Check Backend Status
server.get("/", function (req, res) {
    res.json({
        Message: "EventSphere Backend is Running",
        Status: "Success"
    });
});

// 404 - Unknown Route
server.use(function (req, res) {
    res.status(404).json({
        Message: "Route not found"
    });
});

// Global Error Handling Middleware
server.use(function (err, req, res, next) {

    if (err && err.type === "entity.parse.failed") {
        return res.status(400).json({
            Message: "Invalid JSON body"
        });
    }

    console.error(err);

    res.status(500).json({
        Message: "Something went wrong"
    });
});

// Start Server
var PORT = process.env.PORT || 5000;

server.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}`);
});
