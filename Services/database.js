// Shared MongoDB connection for the Communication, Notifications and Chatbot modules.
require("dotenv").config();
var { MongoClient } = require("mongodb");

var client = new MongoClient(process.env.MONGO_URL, { maxPoolSize: 20 });
var db = client.db((process.env.DATABASE_NAME || "EventSphereManagement").trim());

var ready = (async function () {
    await client.connect();
    await db.collection("notifications").createIndex({ userId: 1, createdAt: -1 });
    await db.collection("notifications").createIndex({ uniqueKey: 1 }, { unique: true, partialFilterExpression: { uniqueKey: { $exists: true } } });
    await db.collection("appointments").createIndex({ exhibitorId: 1, startTime: 1 });
    await db.collection("appointments").createIndex({ attendeeId: 1, startTime: 1 });
    await db.collection("chat_conversations").createIndex({ userId: 1, updatedAt: -1 });
    await db.collection("chat_actions").createIndex({ expiresAt: 1 }, { expireAfterSeconds: 86400 });
})();
ready.catch(function (error) { console.error("Shared DB init failed:", error.message); });

module.exports = { db: db, ready: ready };
