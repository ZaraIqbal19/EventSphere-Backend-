// Stored notifications + real-time push (Server-Sent Events). Used by every module.
var { ObjectId } = require("mongodb");
var { db } = require("./database");

var clients = new Map(); // userId -> Set of open SSE responses

function push(userId, event, data) {
    var set = clients.get(String(userId));
    if (!set) return;
    set.forEach(function (res) { res.write("event: " + event + "\ndata: " + JSON.stringify(data) + "\n\n"); });
}

// Live update for everyone who is connected. Send ids and statuses only, never private data.
function broadcast(event, data) {
    clients.forEach(function (set, userId) { push(userId, event, data); });
}

// A notification failure must never fail the business action that triggered it.
async function notify(userIds, type, title, message, data, uniqueKey) {
    try {
        var unique = Array.from(new Set([].concat(userIds).filter(Boolean).map(String)));
        for (var i = 0; i < unique.length; i++) {
            var doc = { userId: new ObjectId(unique[i]), type: type, title: title, message: message, data: data || {}, readAt: null, createdAt: new Date() };
            if (uniqueKey) doc.uniqueKey = uniqueKey + ":" + unique[i];
            try {
                await db.collection("notifications").insertOne(doc);
                push(unique[i], "notification", doc);
            } catch (error) {
                if (error.code !== 11000) throw error;
            }
        }
    } catch (error) {
        console.error("Notification failed:", error.message);
    }
}

async function organizerIds() {
    var list = await db.collection("users").find({ role: { $in: ["Organizer", "Admin"] }, status: "active" }).project({ _id: 1 }).toArray();
    return list.map(function (u) { return u._id; });
}

// Exhibitors who applied to the expo and attendees registered for it.
async function expoAudience(expoId) {
    var applicants = await db.collection("expo_applications").distinct("userId", { expoId: expoId, status: { $in: ["pending", "approved"] } });
    var attendees = await db.collection("registrations").distinct("userId", { expoId: expoId });
    return applicants.concat(attendees);
}

// Creates one reminder per user per session, 60 minutes before it starts.
async function sendSessionReminders() {
    try {
        var now = new Date();
        var soon = await db.collection("expo_sessions").find({ startTime: { $gt: now, $lte: new Date(now.getTime() + 3600000) }, status: { $ne: "cancelled" } }).toArray();
        for (var i = 0; i < soon.length; i++) {
            var userIds = await db.collection("registrations").distinct("userId", { sessionId: soon[i]._id });
            await notify(userIds, "session_reminder", "Session starting soon", "\"" + soon[i].title + "\" starts within an hour.",
                { sessionId: soon[i]._id }, "reminder:" + soon[i]._id + ":" + soon[i].startTime.getTime());
        }
    } catch (error) {
        console.error("Session reminder job failed:", error.message);
    }
}

module.exports = { clients: clients, push: push, broadcast: broadcast, notify: notify, organizerIds: organizerIds, expoAudience: expoAudience, sendSessionReminders: sendSessionReminders };
