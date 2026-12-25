// Notification and real-time APIs. Available to every logged-in role; each user sees only their own.
var express = require("express");
var jwt = require("jsonwebtoken");
var { ObjectId } = require("mongodb");
var { auth } = require("../Authentication & Authorization/auth");
var { db } = require("../Services/database");
var { clients } = require("../Services/notify");

var router = express.Router();
var notifications = db.collection("notifications");

router.use(auth());

async function listNotifications(req, res, unreadOnly) {
    try {
        var filter = { userId: new ObjectId(req.user.id) };
        var unreadCount = await notifications.countDocuments(Object.assign({ readAt: null }, filter));
        if (unreadOnly) filter.readAt = null;
        var page = Math.max(1, parseInt(req.query.page) || 1);
        var limit = Math.min(100, Math.max(1, parseInt(req.query.limit) || 20));
        var list = await notifications.find(filter).sort({ createdAt: -1 }).skip((page - 1) * limit).limit(limit).toArray();
        res.json({ Page: page, Limit: limit, Total: await notifications.countDocuments(filter), Unread: unreadCount, Notifications: list });
    } catch (error) {
        console.error(error);
        res.status(500).json({ Message: "Something went wrong" });
    }
}

router.get("/get-notifications", function (req, res) { return listNotifications(req, res, false); });

router.get("/get-unread-notifications", function (req, res) { return listNotifications(req, res, true); });

router.put("/mark-notification-read/:id", async function (req, res) {
    try {
        if (!ObjectId.isValid(req.params.id)) return res.status(400).json({ Message: "Invalid id" });
        var result = await notifications.updateOne({ _id: new ObjectId(req.params.id), userId: new ObjectId(req.user.id) }, { $set: { readAt: new Date() } });
        if (!result.matchedCount) return res.status(404).json({ Message: "Notification not found" });
        res.json({ Message: "Notification marked as read" });
    } catch (error) {
        console.error(error);
        res.status(500).json({ Message: "Something went wrong" });
    }
});

router.put("/mark-all-notifications-read", async function (req, res) {
    try {
        var result = await notifications.updateMany({ userId: new ObjectId(req.user.id), readAt: null }, { $set: { readAt: new Date() } });
        res.json({ Message: "All notifications marked as read", Updated: result.modifiedCount });
    } catch (error) {
        console.error(error);
        res.status(500).json({ Message: "Something went wrong" });
    }
});

router.delete("/delete-notification/:id", async function (req, res) {
    try {
        if (!ObjectId.isValid(req.params.id)) return res.status(400).json({ Message: "Invalid id" });
        var result = await notifications.deleteOne({ _id: new ObjectId(req.params.id), userId: new ObjectId(req.user.id) });
        if (!result.deletedCount) return res.status(404).json({ Message: "Notification not found" });
        res.json({ Message: "Notification deleted" });
    } catch (error) {
        console.error(error);
        res.status(500).json({ Message: "Something went wrong" });
    }
});

// Server-Sent Events. The stream closes when the access token expires; the client reconnects with a fresh one.
router.get("/stream", function (req, res) {
    var userId = String(req.user.id);
    res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache", Connection: "keep-alive" });
    res.write("event: connected\ndata: {}\n\n");
    if (!clients.has(userId)) clients.set(userId, new Set());
    clients.get(userId).add(res);
    var expires = jwt.decode(req.headers.authorization.slice(7)).exp * 1000;
    var heartbeat = setInterval(function () {
        if (Date.now() >= expires) return res.end();
        res.write(": keep-alive\n\n");
    }, 25000);
    req.on("close", function () {
        clearInterval(heartbeat);
        var set = clients.get(userId);
        if (set) { set.delete(res); if (!set.size) clients.delete(userId); }
    });
});

module.exports = router;
