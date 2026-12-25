// Conversations, unread count and appointments. Messages are sent through each role's own send API.
var express = require("express");
var { z } = require("zod");
var { ObjectId } = require("mongodb");
var { auth } = require("../Authentication & Authorization/auth");
var { db } = require("../Services/database");
var { notify } = require("../Services/notify");

var router = express.Router();
var messages = db.collection("messages");
var appointments = db.collection("appointments");
var users = db.collection("users");

router.use(auth());

var isOrganizer = function (req) { return req.user.role === "Organizer"; };

// Organizers share one inbox: messages addressed to "any organizer" are stored with toUserId null.
var inboxIds = function (req) { return isOrganizer(req) ? [new ObjectId(req.user.id), null] : [new ObjectId(req.user.id)]; };

var fail = function (res, error) {
    console.error(error);
    return res.status(500).json({ Message: "Something went wrong" });
};

router.get("/get-conversations", async function (req, res) {
    try {
        var me = new ObjectId(req.user.id);
        var mine = inboxIds(req);
        var list = await messages.aggregate([
            { $match: { $or: [{ fromUserId: me }, { toUserId: { $in: mine } }] } },
            { $sort: { createdAt: -1 } },
            {
                $group: {
                    _id: { $cond: [{ $eq: ["$fromUserId", me] }, "$toUserId", "$fromUserId"] },
                    lastSubject: { $first: "$subject" }, lastMessage: { $first: "$body" }, lastMessageAt: { $first: "$createdAt" },
                    unread: { $sum: { $cond: [{ $and: [{ $ne: ["$fromUserId", me] }, { $eq: [{ $ifNull: ["$readAt", null] }, null] }] }, 1, 0] } }
                }
            },
            { $sort: { lastMessageAt: -1 } },
            { $limit: 100 },
            { $lookup: { from: "users", localField: "_id", foreignField: "_id", as: "other" } }
        ]).toArray();
        res.json({
            Conversations: list.map(function (c) {
                var other = c.other[0] || {};
                return { userId: c._id || "organizer", name: other.name || "Organizer", role: other.role || "Organizer", lastSubject: c.lastSubject, lastMessage: c.lastMessage, lastMessageAt: c.lastMessageAt, unread: c.unread };
            })
        });
    } catch (error) { return fail(res, error); }
});

// :userId is the other person's id, or the word "organizer" for the shared organizer inbox.
router.get("/get-conversation-messages/:userId", async function (req, res) {
    try {
        var param = req.params.userId;
        if (param !== "organizer" && !ObjectId.isValid(param)) return res.status(400).json({ Message: "Invalid user id" });
        var me = new ObjectId(req.user.id);
        var other = param === "organizer" ? null : new ObjectId(param);
        var list = await messages.find({ $or: [{ fromUserId: me, toUserId: other }, { fromUserId: other, toUserId: { $in: inboxIds(req) } }] })
            .sort({ createdAt: -1 }).limit(200).toArray();
        res.json({ Total: list.length, Messages: list.reverse() });
    } catch (error) { return fail(res, error); }
});

router.put("/mark-message-read/:messageId", async function (req, res) {
    try {
        if (!ObjectId.isValid(req.params.messageId)) return res.status(400).json({ Message: "Invalid id" });
        var result = await messages.updateOne({ _id: new ObjectId(req.params.messageId), toUserId: { $in: inboxIds(req) } }, { $set: { readAt: new Date() } });
        if (!result.matchedCount) return res.status(404).json({ Message: "Message not found" });
        res.json({ Message: "Message marked as read" });
    } catch (error) { return fail(res, error); }
});

router.get("/get-unread-message-count", async function (req, res) {
    try {
        res.json({ Unread: await messages.countDocuments({ toUserId: { $in: inboxIds(req) }, readAt: null }) });
    } catch (error) { return fail(res, error); }
});

var appointmentSchema = z.object({
    exhibitorId: z.string().regex(/^[0-9a-fA-F]{24}$/, "Invalid exhibitorId"),
    expoId: z.string().regex(/^[0-9a-fA-F]{24}$/, "Invalid expoId"),
    startTime: z.string().datetime({ offset: true, message: "startTime must be an ISO date-time" }),
    purpose: z.string().trim().min(3).max(500)
}).strict();

router.post("/request-appointment", auth("Attendee"), async function (req, res) {
    try {
        var parsed = appointmentSchema.safeParse(req.body);
        if (!parsed.success) return res.status(400).json({ Message: "Validation failed", Errors: parsed.error.issues.map(function (i) { return i.message; }) });
        var input = parsed.data;
        var exhibitorId = new ObjectId(input.exhibitorId);
        var start = new Date(input.startTime);
        var expo = await db.collection("expos").findOne({ _id: new ObjectId(input.expoId), status: "published" });
        if (!expo) return res.status(404).json({ Message: "Published expo not found" });
        var participating = await db.collection("expo_applications").findOne({ userId: exhibitorId, expoId: expo._id, status: "approved" });
        if (!participating) return res.status(404).json({ Message: "This exhibitor is not participating in this expo" });
        if (start <= new Date() || start < expo.startDate || start > expo.endDate) return res.status(400).json({ Message: "Appointment time must be in the future and within the expo dates" });
        var me = new ObjectId(req.user.id);
        var duplicate = await appointments.findOne({ attendeeId: me, exhibitorId: exhibitorId, startTime: start, status: { $in: ["pending", "accepted"] } });
        if (duplicate) return res.status(409).json({ Message: "You already requested this appointment" });
        var doc = { attendeeId: me, exhibitorId: exhibitorId, expoId: expo._id, startTime: start, purpose: input.purpose, status: "pending", createdAt: new Date(), updatedAt: new Date() };
        var result = await appointments.insertOne(doc);
        doc._id = result.insertedId;
        await notify(exhibitorId, "appointment_requested", "Appointment request", "You have a new appointment request for " + expo.title + ".", { appointmentId: doc._id });
        res.status(201).json({ Message: "Appointment requested", Appointment: doc });
    } catch (error) { return fail(res, error); }
});

router.get("/get-appointments", auth("Attendee", "Exhibitor"), async function (req, res) {
    try {
        var field = req.user.role === "Exhibitor" ? "exhibitorId" : "attendeeId";
        var other = req.user.role === "Exhibitor" ? "attendeeId" : "exhibitorId";
        var list = await appointments.aggregate([
            { $match: { [field]: new ObjectId(req.user.id) } },
            { $sort: { startTime: 1 } },
            { $limit: 200 },
            { $lookup: { from: "users", localField: other, foreignField: "_id", as: "other" } },
            { $lookup: { from: "expos", localField: "expoId", foreignField: "_id", as: "expo" } },
            { $addFields: { otherName: { $arrayElemAt: ["$other.name", 0] }, expoTitle: { $arrayElemAt: ["$expo.title", 0] } } },
            { $project: { other: 0, expo: 0 } }
        ]).toArray();
        res.json({ Total: list.length, Appointments: list });
    } catch (error) { return fail(res, error); }
});

router.put("/respond-appointment/:appointmentId", auth("Exhibitor"), async function (req, res) {
    try {
        if (!ObjectId.isValid(req.params.appointmentId)) return res.status(400).json({ Message: "Invalid id" });
        var status = req.body.status;
        if (status !== "accepted" && status !== "rejected") return res.status(400).json({ Message: "status must be accepted or rejected" });
        var id = new ObjectId(req.params.appointmentId);
        var me = new ObjectId(req.user.id);
        var appointment = await appointments.findOne({ _id: id, exhibitorId: me, status: "pending" });
        if (!appointment) return res.status(404).json({ Message: "Pending appointment not found" });
        if (status === "accepted" && await appointments.findOne({ exhibitorId: me, startTime: appointment.startTime, status: "accepted" })) {
            return res.status(409).json({ Message: "You already accepted another appointment at this time" });
        }
        await appointments.updateOne({ _id: id, status: "pending" }, { $set: { status: status, updatedAt: new Date() } });
        await notify(appointment.attendeeId, "appointment_" + status, "Appointment " + status, "Your appointment request was " + status + ".", { appointmentId: id });
        res.json({ Message: "Appointment " + status });
    } catch (error) { return fail(res, error); }
});

router.put("/cancel-appointment/:appointmentId", auth("Attendee"), async function (req, res) {
    try {
        if (!ObjectId.isValid(req.params.appointmentId)) return res.status(400).json({ Message: "Invalid id" });
        var appointment = await appointments.findOneAndUpdate(
            { _id: new ObjectId(req.params.appointmentId), attendeeId: new ObjectId(req.user.id), status: { $in: ["pending", "accepted"] } },
            { $set: { status: "cancelled", updatedAt: new Date() } }
        );
        if (!appointment) return res.status(404).json({ Message: "Active appointment not found" });
        await notify(appointment.exhibitorId, "appointment_cancelled", "Appointment cancelled", "An attendee cancelled an appointment.", { appointmentId: appointment._id });
        res.json({ Message: "Appointment cancelled" });
    } catch (error) { return fail(res, error); }
});

module.exports = router;
