require('dotenv').config();
var express = require('express');
var server = express();
// Import Middleware Packages
var helmet = require('helmet');
var cookieParser = require('cookie-parser');
var cors = require('cors');
var crypto = require('crypto');
var rateLimit = require('express-rate-limit');
var { db: sharedDb, ready: sharedDbReady } = require('./Services/database');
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
    origin: [
        "https://event-sphere-front-end.vercel.app",
        "http://localhost:3000"
    ],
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

var publicExpos = sharedDb.collection('expos');
server.get('/public/expos', rateLimit({
    windowMs: 60 * 1000,
    max: 60,
    standardHeaders: true,
    legacyHeaders: false
}), async function (req, res) {
    try {
        await sharedDbReady;
        var expos = await publicExpos.find({
            status: 'published',
            endDate: { $gte: new Date() }
        })
            .sort({ startDate: 1 })
            .limit(50)
            .project({
                title: 1,
                status: 1,
                theme: 1,
                location: 1,
                description: 1,
                startDate: 1,
                endDate: 1,
                'image.url': 1
            })
            .toArray();

        return res.json({
            Total: expos.length,
            Expos: expos.map(function (expo) {
                return {
                    _id: expo._id,
                    title: expo.title,
                    status: expo.status,
                    theme: expo.theme,
                    location: expo.location,
                    description: expo.description,
                    startDate: expo.startDate,
                    endDate: expo.endDate,
                    imageUrl: expo.image && expo.image.url
                };
            })
        });
    } catch (error) {
        console.error(error);
        return res.status(503).json({ Message: 'Public events are unavailable' });
    }
});

var ticketBookings = sharedDb.collection('ticket_bookings');
server.get('/tickets/verify/:token', rateLimit({
    windowMs: 60 * 1000,
    max: 30,
    standardHeaders: true,
    legacyHeaders: false
}), async function (req, res) {
    try {
        await sharedDbReady;
        if (!/^[0-9a-f]{64}$/i.test(req.params.token)) {
            return res.status(400).json({ Message: 'Invalid ticket token' });
        }
        var booking = await ticketBookings.findOne({ 'tickets.verificationToken': req.params.token });
        if (!booking) return res.json({ valid: false, ticket: null });
        var ticket = (booking.tickets || []).find(function (entry) {
            return entry.verificationToken === req.params.token;
        });
        if (!ticket) return res.json({ valid: false, ticket: null });
        return res.json({
            valid: false,
            ticket: {
                eventTitle: booking.eventTitle,
                ticketId: ticket.ticketId,
                status: booking.isDemoPayment
                    ? 'Demo pass — not valid for real-world entry'
                    : booking.status
            }
        });
    } catch (error) {
        console.error(error);
        return res.status(503).json({ Message: 'Ticket verification is unavailable' });
    }
});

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
