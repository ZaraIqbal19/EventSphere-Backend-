// Actions the chatbot may perform. Each one is an existing API, called with the user's own token,
// so validation, permissions and business rules are exactly the same as for the app.
// Format: [name, method, path, description, parameters]. A trailing "!" marks a required parameter.

var common = [
    ["get_my_profile", "GET", "/auth/myprofile", "Logged-in user's account"],
    ["get_notifications", "GET", "/notifications/get-notifications", "My notifications"],
    ["mark_all_notifications_read", "PUT", "/notifications/mark-all-notifications-read", "Mark all notifications read"],
    ["get_conversations", "GET", "/communication/get-conversations", "My message conversations"],
    ["get_conversation_messages", "GET", "/communication/get-conversation-messages/{userId}", "Messages with one person ('organizer' for the organizer inbox)", { userId: "string!" }]
];

var message = { toUserId: "string", subject: "string!", body: "string!" };

var tools = {
    Organizer: [
        ["get_dashboard", "GET", "/organizer/dashboard/summary", "Analytics totals"],
        ["get_expo_report", "GET", "/organizer/reports", "Expo-wise report"],
        ["get_expo_analytics", "GET", "/organizer/expos/{id}/analytics", "Analytics for one expo", { id: "string!" }],
        ["search_expos", "GET", "/organizer/search-expos", "Find expos", { q: "string", category: "string", status: "string" }],
        ["create_expo", "POST", "/organizer/create-expos", "Create a draft expo (ISO dates with timezone)", { title: "string!", location: "string!", startDate: "string!", endDate: "string!", description: "string", theme: "string", category: "string", venue: "string" }],
        ["update_expo", "PUT", "/organizer/update-expo/{id}", "Edit expo details", { id: "string!", title: "string", location: "string", startDate: "string", endDate: "string", description: "string" }],
        ["publish_expo", "PUT", "/organizer/publish-expo/{id}/", "Publish a draft expo", { id: "string!" }],
        ["update_expo_status", "PUT", "/organizer/update-expo-status/{id}", "Set expo status", { id: "string!", status: "string!" }],
        ["delete_expo", "DELETE", "/organizer/delete-expo/{id}", "Delete or archive an expo", { id: "string!" }],
        ["get_floors", "GET", "/organizer/get-floors", "My floors"],
        ["create_floor", "POST", "/organizer/create-floor", "Create a floor", { floorName: "string!", description: "string" }],
        ["get_all_booths", "GET", "/organizer/get-all-booths", "All booths"],
        ["get_available_booths", "GET", "/organizer/get-available-booths", "Booths free for an expo's dates", { expoId: "string!" }],
        ["create_booth", "POST", "/organizer/create-booth/{floorId}", "Add a booth to a floor", { floorId: "string!", boothNumber: "string!", size: "string!", price: "number" }],
        ["get_allocated_booths", "GET", "/organizer/get-allocated-booths/{expoId}", "Booths allocated to an expo", { expoId: "string!" }],
        ["allocate_booth", "POST", "/organizer/allocate-booth/{expoId}/{boothId}", "Allocate a booth to an expo", { expoId: "string!", boothId: "string!" }],
        ["allocate_multiple_booths", "POST", "/organizer/allocate-multiple-booths/{expoId}", "Allocate several booths to an expo", { expoId: "string!", boothIds: "array!" }],
        ["remove_booth_allocation", "DELETE", "/organizer/delete-allocated-booth/{expoId}/{boothId}", "Remove a booth from an expo", { expoId: "string!", boothId: "string!" }],
        ["assign_booth_to_exhibitor", "POST", "/organizer/assign-allocated-booth/{expoId}/{boothId}", "Give an expo booth to an approved exhibitor", { expoId: "string!", boothId: "string!", exhibitorId: "string!" }],
        ["get_expo_applications", "GET", "/organizer/expo-applications", "Exhibitor applications for expos", { expoId: "string", status: "string" }],
        ["approve_expo_application", "PUT", "/organizer/approve-expo-application/{applicationId}", "Approve an expo application", { applicationId: "string!" }],
        ["reject_expo_application", "PUT", "/organizer/reject-expo-application/{applicationId}", "Reject an expo application", { applicationId: "string!", reason: "string" }],
        ["get_exhibitor_requests", "GET", "/organizer/exhibitor-applications", "Requests to become an exhibitor", { status: "string" }],
        ["approve_exhibitor_request", "PUT", "/organizer/approve-exhibitor/{requestId}", "Approve a request to become exhibitor", { requestId: "string!" }],
        ["reject_exhibitor_request", "PUT", "/organizer/reject-exhibitor/{requestId}", "Reject a request to become exhibitor", { requestId: "string!" }],
        ["get_booth_requests", "GET", "/organizer/get-booth-requests", "Pending booth requests", { expoId: "string" }],
        ["approve_booth_request", "PUT", "/organizer/approve-booth-request/{expoId}/{boothId}", "Approve a booth request", { expoId: "string!", boothId: "string!" }],
        ["reject_booth_request", "PUT", "/organizer/reject-booth-request/{expoId}/{boothId}", "Reject a booth request", { expoId: "string!", boothId: "string!", reason: "string" }],
        ["get_all_sessions", "GET", "/organizer/get-all-sessions", "All sessions and workshops"],
        ["create_session", "POST", "/organizer/expos/{id}/sessions", "Add a session. speaker is {name}", { id: "string!", title: "string!", topic: "string!", speaker: "object!", location: "string!", startTime: "string!", endTime: "string!", sessionType: "string" }],
        ["update_session", "PATCH", "/organizer/expos/{id}/sessions/{sessionId}", "Change a session", { id: "string!", sessionId: "string!", title: "string", location: "string", startTime: "string", endTime: "string" }],
        ["delete_session", "DELETE", "/organizer/expos/{id}/sessions/{sessionId}", "Delete a session", { id: "string!", sessionId: "string!" }],
        ["get_feedback", "GET", "/organizer/feedback", "All feedback and reported issues"],
        ["get_support_requests", "GET", "/organizer/support-requests", "Support requests", { status: "string" }],
        ["respond_support_request", "PUT", "/organizer/respond-support-request/{supportId}", "Reply to a support request", { supportId: "string!", response: "string!", status: "string" }],
        ["send_message", "POST", "/organizer/send-message", "Message a user", { toUserId: "string!", subject: "string!", body: "string!" }]
    ],
    Exhibitor: [
        ["get_company_profile", "GET", "/exhibitor/company-profile", "My company profile"],
        ["update_company_profile", "PUT", "/exhibitor/company-profile-update", "Update company information", { companyName: "string", description: "string", category: "string", website: "string", contactEmail: "string", contactPhone: "string", address: "string" }],
        ["get_published_expos", "GET", "/exhibitor/expos", "Published expos, optionally searched", { q: "string" }],
        ["get_available_booths", "GET", "/exhibitor/expo-details/{id}/available-booths", "Free booths of an expo with prices", { id: "string!", maxPrice: "number" }],
        ["apply_for_expo", "POST", "/exhibitor/apply-expo", "Apply for an expo (boothId optional)", { expoId: "string!", boothId: "string", message: "string" }],
        ["get_my_applications", "GET", "/exhibitor/my-expos", "My applications and their status"],
        ["withdraw_application", "PUT", "/exhibitor/withdraw-expos/{applicationId}", "Withdraw a pending application", { applicationId: "string!" }],
        ["request_booth", "POST", "/exhibitor/request-booth/{expoId}/{boothId}", "Request a booth (organizer approves)", { expoId: "string!", boothId: "string!" }],
        ["get_my_booth_requests", "GET", "/exhibitor/my-booth-requests", "My booth requests"],
        ["get_my_booths", "GET", "/exhibitor/booths/mine", "My allocated booths"],
        ["get_products", "GET", "/exhibitor/products", "My products and services"],
        ["add_product", "POST", "/exhibitor/products", "Add a product or service", { name: "string!", type: "string!", description: "string", price: "number" }],
        ["get_application_documents", "GET", "/exhibitor/get-submitted-documents/{applicationId}", "Documents of an application", { applicationId: "string!" }],
        ["get_neighbors", "GET", "/exhibitor/neighbors", "Neighbouring exhibitors"],
        ["send_message", "POST", "/exhibitor/messages", "Message the organizer (omit toUserId) or an exhibitor", message],
        ["submit_feedback", "POST", "/exhibitor/feedback", "Submit feedback", { message: "string!", rating: "number", type: "string" }],
        ["create_support_request", "POST", "/exhibitor/support-requests", "Ask for support", { subject: "string!", message: "string!" }],
        ["get_appointments", "GET", "/communication/get-appointments", "Appointment requests"],
        ["respond_appointment", "PUT", "/communication/respond-appointment/{appointmentId}", "Accept or reject an appointment", { appointmentId: "string!", status: "string!" }]
    ],
    Attendee: [
        ["find_expos", "GET", "/attendee/expos", "Published expos", { q: "string", when: "string" }],
        ["get_upcoming_expos", "GET", "/attendee/upcoming-expos", "Upcoming expos"],
        ["register_for_expo", "POST", "/attendee/expos/{expoId}/register", "Register for an expo", { expoId: "string!" }],
        ["cancel_expo_registration", "DELETE", "/attendee/expos/{expoId}/register", "Cancel expo registration", { expoId: "string!" }],
        ["get_my_registrations", "GET", "/attendee/my/registrations", "My registered expos"],
        ["search_exhibitors", "GET", "/attendee/expos/{expoId}/exhibitors", "Exhibitors of an expo", { expoId: "string!", q: "string", category: "string", product: "string" }],
        ["get_sessions", "GET", "/attendee/expos/{expoId}/sessions", "Sessions and workshops of an expo", { expoId: "string!" }],
        ["register_for_session", "POST", "/attendee/sessions/{sessionId}/register", "Book a session or workshop", { sessionId: "string!" }],
        ["cancel_session_registration", "DELETE", "/attendee/sessions/{sessionId}/register", "Cancel a session booking", { sessionId: "string!" }],
        ["bookmark_session", "POST", "/attendee/sessions/{sessionId}/bookmark", "Bookmark a session", { sessionId: "string!" }],
        ["remove_bookmark", "DELETE", "/attendee/sessions/{sessionId}/bookmark", "Remove a bookmark", { sessionId: "string!" }],
        ["get_my_schedule", "GET", "/attendee/my/schedule", "My registered and bookmarked sessions"],
        ["send_message", "POST", "/attendee/messages", "Message the organizer (omit toUserId) or an exhibitor", message],
        ["request_appointment", "POST", "/communication/request-appointment", "Request an appointment", { exhibitorId: "string!", expoId: "string!", startTime: "string!", purpose: "string!" }],
        ["get_appointments", "GET", "/communication/get-appointments", "My appointments"],
        ["submit_feedback", "POST", "/attendee/feedback", "Submit feedback", { message: "string!", rating: "number", type: "string" }],
        ["create_support_request", "POST", "/attendee/support-requests", "Ask for support", { subject: "string!", message: "string!" }]
    ]
};

Object.keys(tools).forEach(function (role) { tools[role] = tools[role].concat(common); });

module.exports = tools;
